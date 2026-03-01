'use strict';

/**
 * Interactsh Client Stub
 * Standalone stub — no external Interactsh dependency needed
 */
const { createModuleLogger } = require('./logger');
const log = createModuleLogger('interactsh-client');

class InteractshClient {
  constructor(options = {}) {
    this.serverUrl = options.serverUrl || process.env.INTERACTSH_SERVER || '';
    this.registered = false;
    this.correlationId = null;
  }

  async register() {
    log.info('Interactsh client register called (standalone stub)');
    this.registered = true;
    this.correlationId = 'stub-' + Date.now();
    return { correlationId: this.correlationId };
  }

  async poll() {
    return [];
  }

  async deregister() {
    this.registered = false;
  }

  getUrl() {
    return this.correlationId ? `${this.serverUrl}/${this.correlationId}` : null;
  }
}

module.exports = InteractshClient;
