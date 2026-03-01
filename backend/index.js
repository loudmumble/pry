'use strict';

const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { createModuleLogger } = require('./modules/logger');

const log = createModuleLogger('server');
const PORT = parseInt(process.env.PROTEUS_PORT || '3004', 10);

function createApp() {
  const app = express();

  app.use(helmet());
  app.use(cors());
  app.use(express.json({ limit: '10mb' }));

  const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: 300,
    standardHeaders: true,
    legacyHeaders: false,
  });
  app.use('/api/', limiter);

  app.get('/api/health', (_req, res) => {
    res.json({
      service: 'proteus',
      version: require('../package.json').version,
      status: 'healthy',
      uptime: process.uptime(),
    });
  });

  app.use('/api', require('./routes/proxy'));

  app.use((_req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

  app.use((err, _req, res, _next) => {
    log.error('Unhandled error', { error: err.message, stack: err.stack });
    res.status(err.status || 500).json({
      error: process.env.NODE_ENV === 'production' ? 'Internal server error' : err.message,
    });
  });

  return app;
}

async function start() {
  const app = createApp();

  const server = app.listen(PORT, () => {
    log.info(`Proteus server listening on port ${PORT}`);
  });

  const shutdown = (signal) => {
    log.info(`Received ${signal}, shutting down`);
    server.close(() => {
      log.info('Server shut down complete');
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  return { app, server };
}

if (require.main === module) {
  start();
}

module.exports = { createApp, start };
