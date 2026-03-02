'use strict';

const { spawn, exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);
const { v4: uuidv4 } = require('uuid');
const { createModuleLogger } = require('./logger');
const log = createModuleLogger('tool-wrapper');

class ToolWrapper {
  constructor(options = {}) {
    this.toolName = options.toolName || 'base';
    this.binary = options.binary || '';
    this.category = options.category || 'general';
    this.listeners = {};
  }

  async isAvailable() {
    try {
      await execAsync(`which ${this.binary}`);
      return { available: true, path: this.binary };
    } catch {
      return { available: false, error: `${this.toolName} not found in PATH` };
    }
  }

  async execute(target, options = {}) {
    const scanId = uuidv4();
    const startTime = Date.now();
    const args = this.buildArgs(target, options);

    this._emit('started', { scanId, tool: this.toolName, target });
    log.info(`Executing ${this.toolName}`, { target, scanId });

    return new Promise((resolve, reject) => {
      const proc = spawn(this.binary, args, {
        cwd: options.cwd || process.cwd(),
        env: { ...process.env, ...options.env },
      });
      let stdout = '';
      let stderr = '';

      proc.stdout.on('data', (data) => {
        stdout += data.toString();
        this._emit('output', { scanId, type: 'stdout', data: data.toString() });
      });

      proc.stderr.on('data', (data) => {
        stderr += data.toString();
      });

      proc.on('close', async (code) => {
        const durationMs = Date.now() - startTime;
        const parsed = await this.parseOutput(stdout, options.action);
        log.info(`${this.toolName} completed`, { scanId, exitCode: code, durationMs });
        this._emit('completed', { scanId, results: parsed, exitCode: code });
        resolve({ scanId, results: parsed, exitCode: code, durationMs, stderr });
      });

      proc.on('error', (err) => {
        log.error(`${this.toolName} execution failed`, { error: err.message });
        reject(new Error(`${this.toolName} execution failed: ${err.message}`));
      });
    });
  }

  buildArgs(_target, _options) { return []; }
  async parseOutput(stdout, _action) { return { raw: stdout, findings: [], metadata: {} }; }

  on(event, fn) {
    if (!this.listeners[event]) this.listeners[event] = [];
    this.listeners[event].push(fn);
  }

  _emit(event, data) {
    if (this.listeners[event]) {
      for (const fn of this.listeners[event]) fn(data);
    }
  }
}

module.exports = { ToolWrapper };
