'use strict';

const winston = require('winston');
const path = require('path');
const fs = require('fs');
const os = require('os');

const LOG_DIR = path.join(os.homedir(), '.proteus');
const LOG_FILE = path.join(LOG_DIR, 'proteus.log');

if (!fs.existsSync(LOG_DIR)) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
}

const LOG_LEVEL = process.env.LOG_LEVEL || 'info';

const baseFormat = winston.format.combine(
  winston.format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss.SSS' }),
  winston.format.errors({ stack: true })
);

const consoleFormat = winston.format.combine(
  baseFormat,
  winston.format.colorize(),
  winston.format.printf(({ timestamp, level, message, module, ...meta }) => {
    const mod = module ? `[${module}]` : '';
    const extra = Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : '';
    return `${timestamp} ${level} ${mod} ${message}${extra}`;
  })
);

const fileFormat = winston.format.combine(baseFormat, winston.format.json());

const rootLogger = winston.createLogger({
  level: LOG_LEVEL,
  transports: [
    new winston.transports.Console({ format: consoleFormat }),
    new winston.transports.File({ filename: LOG_FILE, format: fileFormat, maxsize: 10 * 1024 * 1024, maxFiles: 5 }),
  ],
});

function createModuleLogger(moduleName) {
  return rootLogger.child({ module: moduleName });
}

module.exports = { createModuleLogger, rootLogger };
