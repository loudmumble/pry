const path = require('path');
const { fork } = require('child_process');
const express = require('express');
const axios = require('axios');
const { createModuleLogger } = require('./logger');

const logger = createModuleLogger('proxy');

class ProxyManager {
  constructor(options = {}) {
    this.db = options.db || null;
    this.io = options.io || null;
    this.childProcess = null;
    this.router = express.Router();
    this.interceptEnabled = false;
    this.responseInterceptEnabled = false;
    this.scopePatterns = [];
    this.scopeEnforced = false;
    this.proxyStatus = {
      running: false,
      port: 8888,
      interceptEnabled: false,
      responseInterceptEnabled: false,
      requestCount: 0
    };

    // Initialize Extensions — each can optionally declare a ui_tab for dynamic tab rendering
    // ui_tab: { icon, panel_type } — panel_type determines which panel component renders in the frontend
    // Panel types: 'generic' (key-value config), 'logger' (enhanced log view), 'scanner' (scan config+results), 
    //              'encoder' (encode/decode tool), 'auth' (auth token tracking), 'custom' (extension-defined)
    this.extensions = [
      { id: 'jwt-decoder', name: 'JWT Decoder', description: 'Decode JWT tokens inline', author: 'PortSwigger', version: '1.0', enabled: false, ui_tab: { icon: 'key', panel_type: 'encoder' }, category: 'encoding' },
      { id: 'cors-scanner', name: 'CORS Scanner', description: 'Test CORS misconfigs', author: 'PortSwigger', version: '1.2', enabled: false, ui_tab: null, category: 'scanner' },
      { id: 'auth-analyzer', name: 'Auth Analyzer', description: 'Track auth tokens across requests', author: 'Simon Bennetts', version: '2.0', enabled: false, ui_tab: { icon: 'shield', panel_type: 'auth' }, category: 'analysis' },
      { id: 'param-miner', name: 'Param Miner', description: 'Discover hidden parameters', author: 'James Kettle', version: '1.5', enabled: false, ui_tab: null, category: 'scanner' },
      { id: 'csp-evaluator', name: 'CSP Evaluator', description: 'Parse and evaluate CSP headers', author: 'Google', version: '1.1', enabled: false, ui_tab: null, category: 'analysis' },
      { id: 'content-type-converter', name: 'Content Type Converter', description: 'JSON↔XML↔form', author: 'PortSwigger', version: '1.0', enabled: false, ui_tab: { icon: 'transform', panel_type: 'encoder' }, category: 'encoding' },
      { id: 'turbo-intruder', name: 'Turbo Intruder', description: 'High-speed payloads', author: 'James Kettle', version: '1.0', enabled: false, ui_tab: { icon: 'speed', panel_type: 'scanner' }, category: 'attack' },
      { id: 'hackvertor', name: 'Hackvertor', description: 'Tag-based encoding/decoding', author: 'Gareth Heyes', version: '1.8', enabled: false, ui_tab: { icon: 'code', panel_type: 'encoder' }, category: 'encoding' },
      { id: 'upload-scanner', name: 'Upload Scanner', description: 'File upload testing payloads', author: 'ModSecurity', version: '1.3', enabled: false, ui_tab: null, category: 'scanner' },
      { id: 'autorize', name: 'Autorize', description: 'Forced browsing & auth testing', author: 'Barak Tawily', version: '1.6', enabled: false, ui_tab: { icon: 'lock', panel_type: 'auth' }, category: 'analysis' },
      { id: 'logger-plus-plus', name: 'Logger++', description: 'Enhanced logging', author: 'Corey D.97', version: '2.1', enabled: false, ui_tab: { icon: 'list', panel_type: 'logger' }, category: 'utility' },
      { id: 'active-scan-plus-plus', name: 'Active Scan++', description: 'Additional scan checks', author: 'James Kettle', version: '1.4', enabled: false, ui_tab: null, category: 'scanner' },
      { id: 'collaborator-everywhere', name: 'Collaborator Everywhere', description: 'Insert collaborator payloads', author: 'James Kettle', version: '1.2', enabled: false, ui_tab: null, category: 'attack' },
      { id: 'sqlmap-integration', name: 'SQLMap Integration', description: 'Link to SQLMap', author: 'Miroslav Stampar', version: '1.0', enabled: false, ui_tab: { icon: 'storage', panel_type: 'scanner' }, category: 'attack' },
      { id: 'retire-js', name: 'Retire.js', description: 'Client-side JS library vulnerability scanning', author: 'Erlend Oftedal', version: '3.0', enabled: false, ui_tab: null, category: 'scanner' }
    ];
    
    // Initialize BChecks
    this.bchecks = [];
    
    this.setupRoutes();
  }

  getRouter() {
    return this.router;
  }

  setupRoutes() {
    this.router.post('/start', this.handleStart.bind(this));
    this.router.post('/stop', this.handleStop.bind(this));
    this.router.get('/status', this.handleStatus.bind(this));
    this.router.post('/intercept', this.handleSetIntercept.bind(this));
    this.router.post('/response-intercept', this.handleSetResponseIntercept.bind(this));
    this.router.post('/forward-response/:id', this.handleForwardResponse.bind(this));
    this.router.post('/drop-response/:id', this.handleDropResponse.bind(this));
    this.router.post('/scope', this.handleSetScope.bind(this));
    this.router.post('/scope-enforced', this.handleSetScopeEnforced.bind(this));
    this.router.post('/upstream-proxy', this.handleSetUpstreamProxy.bind(this));
    this.router.post('/forward/:id', this.handleForward.bind(this));
    this.router.post('/drop/:id', this.handleDrop.bind(this));
    this.router.get('/history', this.handleGetHistory.bind(this));
    this.router.get('/history/:id', this.handleGetHistoryDetail.bind(this));
    this.router.delete('/history', this.handleClearHistory.bind(this));
    this.router.post('/history/cleanup', this.handleCleanupHistory.bind(this));
    this.router.get('/websockets', this.handleGetWebSockets.bind(this));
    this.router.get('/websockets/:id', this.handleGetWebSocketDetail.bind(this));
    this.router.get('/ca-cert', this.handleGetCACert.bind(this));
    this.router.post('/repeat/:id', this.handleRepeatRequest.bind(this));
    this.router.post('/repeat', this.handleRepeatArbitrary.bind(this));
    this.router.post('/intruder/start', this.handleIntruderStart.bind(this));
    this.router.post('/intruder/stop', this.handleIntruderStop.bind(this));
    this.router.get('/sitemap', this.handleGetSitemap.bind(this));
    this.router.post('/analyze', this.handlePassiveAnalysis.bind(this));
    
    // New Routes
    this.router.get('/extensions', this.handleGetExtensions.bind(this));
    this.router.post('/extensions', this.handleUpdateExtension.bind(this));
    this.router.get('/bchecks', this.handleGetBChecks.bind(this));
    this.router.post('/bchecks', this.handleUpdateBCheck.bind(this));
    this.router.post('/bchecks/run', this.handleRunBCheck.bind(this));
    this.router.post('/extensions/execute', this.handleExecuteExtension.bind(this));
    this.router.post('/extensions/run-passive', this.handleRunPassiveExtensions.bind(this));
    this.router.post('/dom/fetch', this.handleDomFetch.bind(this));

    // Decoder routes
    this.router.post('/decoder/encode', this.handleDecoderEncode.bind(this));
    this.router.post('/decoder/decode', this.handleDecoderDecode.bind(this));
    this.router.post('/decoder/hash', this.handleDecoderHash.bind(this));
    this.router.post('/decoder/smart-decode', this.handleSmartDecode.bind(this));

    // Comparer routes
    this.router.post('/comparer/diff', this.handleComparerDiff.bind(this));
    this.router.post('/comparer/items', this.handleComparerAddItem.bind(this));
    this.router.get('/comparer/items', this.handleComparerGetItems.bind(this));
    this.router.delete('/comparer/items', this.handleComparerClearItems.bind(this));

    // Sequencer routes
    this.router.post('/sequencer/collect', this.handleSequencerCollect.bind(this));
    this.router.post('/sequencer/analyze', this.handleSequencerAnalyze.bind(this));
    this.router.get('/sequencer/results', this.handleSequencerGetResults.bind(this));

    // Active Scan Policies (ZAP-style)
    this.router.get('/scan-policies', this.handleGetScanPolicies.bind(this));
    this.router.post('/scan-policies', this.handleCreateScanPolicy.bind(this));
    this.router.put('/scan-policies/:id', this.handleUpdateScanPolicy.bind(this));
    this.router.delete('/scan-policies/:id', this.handleDeleteScanPolicy.bind(this));
    this.router.post('/active-scan', this.handleActiveScan.bind(this));
    this.router.get('/active-scan/status', this.handleActiveScanStatus.bind(this));
    this.router.post('/active-scan/stop', this.handleActiveScanStop.bind(this));
  }

  async handleStart(req, res) {
    try {
      if (this.childProcess) {
        return res.status(400).json({ error: 'Proxy already running' });
      }

      const port = req.body.port || 8888;
      
      // Validate port range
      if (port < 1 || port > 65535) {
        return res.status(400).json({ error: 'Invalid port number. Must be between 1 and 65535.' });
      }
      
      const dbConfig = {
        host: process.env.PG_HOST || '127.0.0.1',
        port: parseInt(process.env.PG_PORT || '5432'),
        database: process.env.PG_DATABASE || 'hog_db',
        user: process.env.PG_USER || 'c2_user',
        password: process.env.PG_PASSWORD,
        ssl: process.env.PG_SSL === 'true' ? { rejectUnauthorized: process.env.PG_SSL_REJECT_UNAUTHORIZED !== 'false' } : false
      };

      const proxyProcessPath = path.join(__dirname, 'proxy-process.js');
      
      // Check if proxy-process.js exists
      const fs = require('fs');
      if (!fs.existsSync(proxyProcessPath)) {
        return res.status(500).json({ error: 'Proxy process script not found at ' + proxyProcessPath });
      }
      
      try {
        this.childProcess = fork(proxyProcessPath, [], {
          stdio: ['pipe', 'pipe', 'pipe', 'ipc']
        });
      } catch (spawnErr) {
        logger.error('Failed to spawn proxy process', spawnErr);
        return res.status(500).json({ error: 'Failed to spawn proxy process: ' + spawnErr.message });
      }

      // Handle stderr for debugging
      this.childProcess.stderr?.on('data', (data) => {
        logger.error('Proxy process stderr: ' + data.toString());
      });

      this.childProcess.on('message', (msg) => this.handleIpcMessage(msg));
      
      this.childProcess.on('error', (err) => {
        logger.error('Proxy process error event', err);
        this.childProcess = null;
        this.proxyStatus.running = false;
        this.io.to('proxy').emit('proxy:error', { message: err.message });
      });
      
      this.childProcess.on('exit', (code, signal) => {
        logger.info(`Proxy process exited with code ${code}, signal ${signal}`);
        this.childProcess = null;
        this.proxyStatus.running = false;
        this.io.to('proxy').emit('proxy:stopped');
      });

      this.childProcess.send({
        type: 'START',
        port,
        dbConfig,
        caDir: path.join(__dirname, '../../data/proxy-ca')
      });

      if (this.interceptEnabled) {
          this.childProcess.send({ type: 'SET_INTERCEPT', enabled: true });
      }
      if (this.responseInterceptEnabled) {
          this.childProcess.send({ type: 'SET_RESPONSE_INTERCEPT', enabled: true });
      }
      if (this.scopePatterns.length > 0) {
          this.childProcess.send({ type: 'SET_SCOPE', patterns: this.scopePatterns });
      }
      this.childProcess.send({ type: 'SET_SCOPE_ENFORCED', enforced: this.scopeEnforced });

      res.json({ success: true, message: 'Proxy starting...', port });
    } catch (error) {
      logger.error('Failed to start proxy', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleStop(req, res) {
    if (!this.childProcess) {
      return res.status(400).json({ error: 'Proxy not running' });
    }
    this.childProcess.send({ type: 'STOP' });
    res.json({ success: true });
  }

  handleStatus(req, res) {
    res.json(this.proxyStatus);
  }

  handleSetIntercept(req, res) {
    this.interceptEnabled = req.body.enabled;
    this.proxyStatus.interceptEnabled = this.interceptEnabled;
    
    if (this.childProcess) {
      this.childProcess.send({ type: 'SET_INTERCEPT', enabled: this.interceptEnabled });
    }
    
    res.json({ success: true, enabled: this.interceptEnabled });
  }

  handleSetResponseIntercept(req, res) {
    this.responseInterceptEnabled = req.body.enabled;
    this.proxyStatus.responseInterceptEnabled = this.responseInterceptEnabled;
    
    if (this.childProcess) {
      this.childProcess.send({ type: 'SET_RESPONSE_INTERCEPT', enabled: this.responseInterceptEnabled });
    }
    
    res.json({ success: true, enabled: this.responseInterceptEnabled });
  }

  handleForwardResponse(req, res) {
    if (!this.childProcess) return res.status(400).json({ error: 'Proxy not running' });
    
    const { id } = req.params;
    const modifiedData = req.body;
    
    this.childProcess.send({ type: 'FORWARD_RESPONSE', requestId: id, modifiedData });
    res.json({ success: true });
  }

  handleDropResponse(req, res) {
    if (!this.childProcess) return res.status(400).json({ error: 'Proxy not running' });
    
    const { id } = req.params;
    this.childProcess.send({ type: 'DROP_RESPONSE', requestId: id });
    res.json({ success: true });
  }

  handleSetScope(req, res) {
    this.scopePatterns = req.body.patterns || [];
    if (this.childProcess) {
      this.childProcess.send({ type: 'SET_SCOPE', patterns: this.scopePatterns });
    }
    res.json({ success: true, patterns: this.scopePatterns });
  }

  handleSetScopeEnforced(req, res) {
    this.scopeEnforced = !!req.body.enforced;
    if (this.childProcess) {
      this.childProcess.send({ type: 'SET_SCOPE_ENFORCED', enforced: this.scopeEnforced });
    }
    res.json({ success: true, enforced: this.scopeEnforced });
  }

  handleForward(req, res) {
    if (!this.childProcess) return res.status(400).json({ error: 'Proxy not running' });
    
    const { id } = req.params;
    const modifiedData = req.body;
    
    this.childProcess.send({ type: 'FORWARD_REQUEST', requestId: id, modifiedData });
    res.json({ success: true });
  }

  handleDrop(req, res) {
    if (!this.childProcess) return res.status(400).json({ error: 'Proxy not running' });
    
    const { id } = req.params;
    this.childProcess.send({ type: 'DROP_REQUEST', requestId: id });
    res.json({ success: true });
  }

  async handleGetHistory(req, res) {
    try {
      const page = parseInt(req.query.page || '1');
      const limit = parseInt(req.query.limit || '50');
      const offset = (page - 1) * limit;
      const sessionId = req.activeSessionId;

      let query = `
        SELECT id, method, protocol, host, port, path, url, response_status, duration_ms, timestamp, is_intercepted, was_modified, COALESCE(LENGTH(response_body), 0) as response_length
        FROM proxy_history
        WHERE 1=1
      `;
      const values = [];
      let paramCount = 1;

      query += ` AND session_id = $${paramCount}`;
      values.push(sessionId);
      paramCount++;

      query += ` ORDER BY timestamp DESC LIMIT $${paramCount} OFFSET $${paramCount + 1}`;
      values.push(limit, offset);

      const result = await this.db.query(query, values);
      
      let countQuery = `SELECT COUNT(*) FROM proxy_history WHERE 1=1`;
      const countValues = [];
      countQuery += ` AND session_id = $1`;
      countValues.push(sessionId);
      const countResult = await this.db.query(countQuery, countValues);
      
      res.json({
        data: result.rows,
        pagination: {
          page,
          limit,
          total: parseInt(countResult.rows[0].count)
        }
      });
    } catch (error) {
      logger.error('Failed to get history', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handleGetHistoryDetail(req, res) {
    try {
      const { id } = req.params;
      const result = await this.db.query('SELECT * FROM proxy_history WHERE id = $1', [id]);
      
      if (result.rows.length === 0) {
        return res.status(404).json({ error: 'Request not found' });
      }
      
      const item = result.rows[0];
      if (item.request_body) item.request_body = item.request_body.toString('utf8');
      if (item.response_body) item.response_body = item.response_body.toString('utf8');

      res.json(item);
    } catch (error) {
      logger.error('Failed to get history detail', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handleClearHistory(req, res) {
    try {
      const sessionId = req.activeSessionId;
      await this.db.query('DELETE FROM proxy_history WHERE session_id = $1', [sessionId]);
      res.json({ success: true });
    } catch (error) {
      logger.error('Failed to clear history', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handleRepeatRequest(req, res) {
      try {
          const { id } = req.params;
          const result = await this.db.query('SELECT * FROM proxy_history WHERE id = $1', [id]);
          if (result.rows.length === 0) return res.status(404).json({ error: 'Request not found' });
          
          const original = result.rows[0];
          
          const options = {
              method: original.method,
              url: original.url,
              headers: original.request_headers,
              data: original.request_body,
              validateStatus: () => true
          };
          
          delete options.headers['content-length'];
          delete options.headers['host'];

          const response = await axios(options);
          
          res.json({
              status: response.status,
              statusText: response.statusText,
              headers: response.headers,
              data: response.data
          });

      } catch (error) {
          logger.error('Repeat request failed', error);
          res.status(500).json({ error: 'Internal server error' });
      }
  }

  // --- Repeater: arbitrary request (no DB lookup) ---
  async handleRepeatArbitrary(req, res) {
    try {
      const { method, url, headers, body } = req.body;
      if (!url) return res.status(400).json({ error: 'URL is required' });

      const startTime = Date.now();
      const options = {
        method: (method || 'GET').toUpperCase(),
        url,
        headers: headers || {},
        data: body || undefined,
        validateStatus: () => true,
        transformResponse: [(data) => data],
        timeout: 30000
      };
      delete options.headers['content-length'];
      delete options.headers['host'];

      const response = await axios(options);
      const duration = Date.now() - startTime;
      const responseBody = typeof response.data === 'string' ? response.data : JSON.stringify(response.data);

      res.json({
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
        body: responseBody,
        size: Buffer.byteLength(responseBody || '', 'utf8'),
        duration
      });
    } catch (error) {
      logger.error('Repeat arbitrary request failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  // --- Intruder Engine ---

  async handleIntruderStart(req, res) {
    try {
      if (this.activeIntruderAttack) {
        return res.status(400).json({ error: 'An intruder attack is already running' });
      }

      const { template, payloads, attackType, concurrency } = req.body;
      if (!template || !payloads) {
        return res.status(400).json({ error: 'Template and payloads are required' });
      }

      const attackId = `intruder-${Date.now()}`;
      this.activeIntruderAttack = attackId;

      res.json({ success: true, attackId });

      // Run attack in background
      this._runIntruderAttack(attackId, template, payloads, attackType || 'sniper', concurrency || 10)
        .catch(err => {
          logger.error(`Intruder attack ${attackId} failed: ${err.message}`);
          this.io.to('proxy').emit('proxy:intruder:error', { attackId, error: err.message });
        })
        .finally(() => {
          this.activeIntruderAttack = null;
          this.io.to('proxy').emit('proxy:intruder:complete', { attackId });
        });
    } catch (error) {
      logger.error('Failed to start intruder attack', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleIntruderStop(req, res) {
    if (!this.activeIntruderAttack) {
      return res.status(400).json({ error: 'No intruder attack running' });
    }
    this.activeIntruderAttack = null;
    res.json({ success: true, message: 'Attack stopping...' });
  }

  async _runIntruderAttack(attackId, templateStr, payloadsStr, attackType, maxConcurrency) {
    // Parse template: extract method, URL from first line, headers, body
    const parsed = this._parseHttpTemplate(templateStr);
    // Extract §marker§ positions from the full template
    const positions = this._extractPositions(templateStr);
    const payloadList = payloadsStr.split('\n').map(p => p.trim()).filter(Boolean);

    if (positions.length === 0) {
      this.io.to('proxy').emit('proxy:intruder:error', { attackId, error: 'No §marker§ positions found in template' });
      return;
    }

    // Generate combinations based on attack type
    const combinations = this._generateCombinations(positions, payloadList, attackType);

    let resultId = 0;
    let running = 0;
    let idx = 0;

    const executeOne = async (combo) => {
      if (this.activeIntruderAttack !== attackId) return; // cancelled

      const currentId = ++resultId;
      const filledTemplate = this._fillTemplate(templateStr, positions, combo.values);
      const filledParsed = this._parseHttpTemplate(filledTemplate);
      const startTime = Date.now();

      try {
        const options = {
          method: filledParsed.method,
          url: filledParsed.url,
          headers: filledParsed.headers,
          data: filledParsed.body || undefined,
          validateStatus: () => true,
          transformResponse: [(data) => data],
          timeout: 15000
        };
        delete options.headers['content-length'];
        delete options.headers['host'];

        const response = await axios(options);
        const duration = Date.now() - startTime;
        const responseBody = typeof response.data === 'string' ? response.data : JSON.stringify(response.data);

        this.io.to('proxy').emit('proxy:intruder:result', {
          attackId,
          id: currentId,
          payload: combo.label,
          status: response.status,
          length: Buffer.byteLength(responseBody || '', 'utf8'),
          time: duration
        });
      } catch (error) {
        this.io.to('proxy').emit('proxy:intruder:result', {
          attackId,
          id: currentId,
          payload: combo.label,
          status: 0,
          length: 0,
          time: Date.now() - startTime,
          error: error.message
        });
      }
    };

    // Concurrency-limited execution
    const queue = [...combinations];
    const workers = [];
    for (let w = 0; w < Math.min(maxConcurrency, queue.length); w++) {
      workers.push((async () => {
        while (queue.length > 0 && this.activeIntruderAttack === attackId) {
          const combo = queue.shift();
          if (combo) await executeOne(combo);
        }
      })());
    }
    await Promise.all(workers);
  }

  _parseHttpTemplate(templateStr) {
    // Remove §markers§ for parsing
    const clean = templateStr.replace(/§/g, '');
    const lines = clean.split('\n');
    const firstLine = lines[0] || '';
    const parts = firstLine.split(' ');
    const method = parts[0] || 'GET';

    // Find the blank line separating headers from body
    let headerEndIdx = lines.length;
    for (let i = 1; i < lines.length; i++) {
      if (lines[i].trim() === '') {
        headerEndIdx = i;
        break;
      }
    }

    const headerLines = lines.slice(1, headerEndIdx);
    const bodyLines = lines.slice(headerEndIdx + 1);

    const headers = {};
    let host = '';
    for (const hl of headerLines) {
      const colonIdx = hl.indexOf(':');
      if (colonIdx > 0) {
        const key = hl.substring(0, colonIdx).trim();
        const val = hl.substring(colonIdx + 1).trim();
        headers[key.toLowerCase()] = val;
        if (key.toLowerCase() === 'host') host = val;
      }
    }

    // Build URL from first line path + Host header
    let urlPath = parts[1] || '/';
    let url;
    if (urlPath.startsWith('http')) {
      url = urlPath;
    } else {
      const protocol = 'https';
      url = `${protocol}://${host}${urlPath}`;
    }

    return {
      method,
      url,
      headers,
      body: bodyLines.join('\n') || null
    };
  }

  _extractPositions(templateStr) {
    const positions = [];
    const regex = /§([^§]+)§/g;
    let match;
    while ((match = regex.exec(templateStr)) !== null) {
      positions.push({
        fullMatch: match[0],
        name: match[1],
        index: match.index
      });
    }
    return positions;
  }

  _fillTemplate(templateStr, positions, values) {
    let result = templateStr;
    // Replace in reverse order to preserve indices
    for (let i = positions.length - 1; i >= 0; i--) {
      const pos = positions[i];
      const value = values[i] !== undefined ? values[i] : pos.name;
      result = result.replace(pos.fullMatch, value);
    }
    return result;
  }

  _generateCombinations(positions, payloads, attackType) {
    const combos = [];

    switch (attackType) {
      case 'sniper': {
        // One position at a time, iterate all payloads for that position
        for (let posIdx = 0; posIdx < positions.length; posIdx++) {
          for (const payload of payloads) {
            const values = positions.map((p, i) => i === posIdx ? payload : p.name);
            combos.push({ values, label: payload });
          }
        }
        break;
      }
      case 'battering_ram': {
        // Same payload in ALL positions simultaneously
        for (const payload of payloads) {
          const values = positions.map(() => payload);
          combos.push({ values, label: payload });
        }
        break;
      }
      case 'pitchfork': {
        // Payloads in lockstep across positions
        for (let i = 0; i < payloads.length; i++) {
          const values = positions.map(() => payloads[i]);
          combos.push({ values, label: payloads[i] });
        }
        break;
      }
      case 'cluster_bomb': {
        // Cartesian product — for simplicity, treat as N positions each getting full payload list
        const generateCartesian = (arrays) => {
          if (arrays.length === 0) return [[]];
          const [first, ...rest] = arrays;
          const restCombos = generateCartesian(rest);
          const result = [];
          for (const item of first) {
            for (const combo of restCombos) {
              result.push([item, ...combo]);
            }
          }
          return result;
        };
        const payloadArrays = positions.map(() => payloads);
        const cartesian = generateCartesian(payloadArrays);
        for (const values of cartesian) {
          combos.push({ values, label: values.join(' | ') });
        }
        break;
      }
      default:
        logger.warn(`Unknown attack type: ${attackType}, falling back to sniper`);
        return this._generateCombinations(positions, payloads, 'sniper');
    }

    return combos;
  }

  handleSetUpstreamProxy(req, res) {
    const { proxy } = req.body;
    
    if (this.childProcess) {
      this.childProcess.send({ type: 'SET_UPSTREAM_PROXY', proxy });
    }
    
    res.json({ success: true, upstreamProxy: proxy || null });
  }

  async handleCleanupHistory(req, res) {
    try {
      const { olderThanDays = 30, limit = 10000 } = req.body;
      const sessionId = req.activeSessionId;
      
      let query = `
        DELETE FROM proxy_history 
        WHERE id IN (
          SELECT id FROM proxy_history 
          WHERE timestamp < NOW() - INTERVAL '${parseInt(olderThanDays)} days'
      `;
      
      query += ` AND session_id = $1`;
      
      query += ` ORDER BY timestamp ASC LIMIT ${parseInt(limit)}
        )
      `;
      
      const result = await this.db.query(query, [sessionId]);
      
      res.json({ 
        success: true, 
        deleted: result.rowCount,
        olderThanDays,
        limit
      });
    } catch (error) {
      logger.error('Failed to cleanup history', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handleGetWebSockets(req, res) {
    try {
      const page = parseInt(req.query.page || '1');
      const limit = parseInt(req.query.limit || '50');
      const offset = (page - 1) * limit;
      
      const result = await this.db.query(`
        SELECT ws_id, url, messages_client, messages_server, duration_ms, started_at
        FROM proxy_websockets
        ORDER BY started_at DESC
        LIMIT $1 OFFSET $2
      `, [limit, offset]);
      
      const countResult = await this.db.query('SELECT COUNT(*) FROM proxy_websockets');
      
      res.json({
        data: result.rows,
        pagination: {
          page,
          limit,
          total: parseInt(countResult.rows[0].count)
        }
      });
    } catch (error) {
      logger.error('Failed to get websockets', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handleGetWebSocketDetail(req, res) {
    try {
      const { id } = req.params;
      const result = await this.db.query(
        'SELECT * FROM proxy_websockets WHERE ws_id = $1',
        [id]
      );
      
      if (result.rows.length === 0) {
        return res.status(404).json({ error: 'WebSocket connection not found' });
      }
      
      res.json(result.rows[0]);
    } catch (error) {
      logger.error('Failed to get websocket detail', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleGetCACert(req, res) {
    try {
      const fs = require('fs');
      const caDir = path.join(__dirname, '../../data/proxy-ca');
      const caCertPath = path.join(caDir, 'ca.crt');
      
      if (!fs.existsSync(caCertPath)) {
        return res.status(404).json({ error: 'CA certificate not found. Start proxy first to generate it.' });
      }
      
      const cert = fs.readFileSync(caCertPath, 'utf8');
      
      res.setHeader('Content-Type', 'application/x-x509-ca-cert');
      res.setHeader('Content-Disposition', 'attachment; filename="hog-proxy-ca.crt"');
      res.send(cert);
    } catch (error) {
      logger.error('Failed to get CA cert', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handleGetSitemap(req, res) {
    try {
      const sessionId = req.activeSessionId;
      
      let query = `
        SELECT DISTINCT host, COUNT(*) as request_count
        FROM proxy_history
        WHERE 1=1
      `;
      const values = [];
      
      query += ' AND session_id = $1';
      values.push(sessionId);
      
      query += ' GROUP BY host ORDER BY request_count DESC';
      
      const hostsResult = await this.db.query(query, values);
      
      const sitemap = [];
      
      for (const row of hostsResult.rows) {
        let pathQuery = `
          SELECT DISTINCT path, method, COUNT(*) as count,
                 MAX(response_status) as last_status
          FROM proxy_history
          WHERE host = $1
        `;
        const pathValues = [row.host];
        
        pathQuery += ' AND session_id = $2';
        pathValues.push(sessionId);
        
        pathQuery += ' GROUP BY path, method ORDER BY count DESC';
        
        const pathsResult = await this.db.query(pathQuery, pathValues);
        
        sitemap.push({
          host: row.host,
          requestCount: parseInt(row.request_count),
          paths: pathsResult.rows.map(p => ({
            path: p.path,
            method: p.method,
            count: parseInt(p.count),
            lastStatus: p.last_status
          }))
        });
      }
      
      res.json({ sitemap });
    } catch (error) {
      logger.error('Failed to generate sitemap', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async handlePassiveAnalysis(req, res) {
    try {
      const { requestId } = req.body;
      
      if (!requestId) {
        return res.status(400).json({ error: 'requestId required' });
      }
      
      const result = await this.db.query(
        'SELECT * FROM proxy_history WHERE id = $1',
        [requestId]
      );
      
      if (result.rows.length === 0) {
        return res.status(404).json({ error: 'Request not found' });
      }
      
      const req_data = result.rows[0];
      const analysis = await this._performPassiveAnalysis(req_data);
      
      res.json({ success: true, analysis });
    } catch (error) {
      logger.error('Failed to perform passive analysis', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async _performPassiveAnalysis(requestData) {
    const analysis = {
      technologies: [],
      securityHeaders: {},
      cookies: [],
      sensitiveData: [],
      cors: null,
      findings: []
    };
    
    const responseHeaders = requestData.response_headers || {};
    const requestHeaders = requestData.request_headers || {};
    const responseBody = requestData.response_body ? requestData.response_body.toString() : '';
    
    if (responseHeaders['server']) {
      analysis.technologies.push({
        category: 'Server',
        name: responseHeaders['server'],
        version: null
      });
    }
    
    if (responseHeaders['x-powered-by']) {
      analysis.technologies.push({
        category: 'Framework',
        name: responseHeaders['x-powered-by'],
        version: null
      });
    }
    
    const securityHeaderChecks = {
      'strict-transport-security': 'HSTS',
      'content-security-policy': 'CSP',
      'x-frame-options': 'X-Frame-Options',
      'x-content-type-options': 'X-Content-Type-Options',
      'x-xss-protection': 'X-XSS-Protection',
      'referrer-policy': 'Referrer-Policy',
      'permissions-policy': 'Permissions-Policy'
    };
    
    for (const [header, name] of Object.entries(securityHeaderChecks)) {
      if (responseHeaders[header]) {
        analysis.securityHeaders[name] = {
          present: true,
          value: responseHeaders[header]
        };
      } else {
        analysis.securityHeaders[name] = {
          present: false,
          finding: `Missing ${name} header`
        };
        analysis.findings.push({
          severity: name === 'CSP' || name === 'HSTS' ? 'medium' : 'low',
          category: 'missing_security_header',
          title: `Missing ${name}`,
          description: `The response does not include the ${name} security header.`
        });
      }
    }
    
    if (responseHeaders['set-cookie']) {
      const cookies = Array.isArray(responseHeaders['set-cookie']) 
        ? responseHeaders['set-cookie'] 
        : [responseHeaders['set-cookie']];
      
      cookies.forEach(cookie => {
        const isSecure = cookie.toLowerCase().includes('secure');
        const isHttpOnly = cookie.toLowerCase().includes('httponly');
        const isSameSite = cookie.toLowerCase().includes('samesite');
        
        analysis.cookies.push({
          value: cookie.split(';')[0],
          secure: isSecure,
          httpOnly: isHttpOnly,
          sameSite: isSameSite
        });
        
        if (!isSecure || !isHttpOnly) {
          analysis.findings.push({
            severity: 'medium',
            category: 'insecure_cookie',
            title: 'Insecure Cookie Configuration',
            description: `Cookie missing ${!isSecure ? 'Secure' : ''} ${!isHttpOnly ? 'HttpOnly' : ''} flag`
          });
        }
      });
    }
    
    if (responseHeaders['access-control-allow-origin']) {
      analysis.cors = {
        allowOrigin: responseHeaders['access-control-allow-origin'],
        allowCredentials: responseHeaders['access-control-allow-credentials'] === 'true',
        allowMethods: responseHeaders['access-control-allow-methods'],
        allowHeaders: responseHeaders['access-control-allow-headers']
      };
      
      if (responseHeaders['access-control-allow-origin'] === '*' && 
          responseHeaders['access-control-allow-credentials'] === 'true') {
        analysis.findings.push({
          severity: 'high',
          category: 'cors_misconfiguration',
          title: 'Dangerous CORS Configuration',
          description: 'CORS allows any origin with credentials enabled'
        });
      }
    }
    
    const sensitivePatterns = [
      { pattern: /api[_-]?key["\s:=]+([a-zA-Z0-9_-]{20,})/gi, type: 'API Key' },
      { pattern: /password["\s:=]+([^\s"',}]{8,})/gi, type: 'Password' },
      { pattern: /bearer\s+([a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)/gi, type: 'JWT Token' },
      { pattern: /[a-f0-9]{32}/gi, type: 'MD5 Hash' },
      { pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g, type: 'Email' },
      { pattern: /\b\d{3}-\d{2}-\d{4}\b/g, type: 'SSN' }
    ];
    
    sensitivePatterns.forEach(({ pattern, type }) => {
      const matches = responseBody.match(pattern);
      if (matches && matches.length > 0) {
        analysis.sensitiveData.push({
          type,
          count: matches.length,
          samples: matches.slice(0, 3)
        });
        
        analysis.findings.push({
          severity: type === 'Password' || type === 'API Key' ? 'high' : 'medium',
          category: 'sensitive_data_exposure',
          title: `${type} Detected in Response`,
          description: `Found ${matches.length} instances of ${type} in the response body`
        });
      }
    });
    
    return analysis;
  }

  // --- Decoder ---

  handleDecoderEncode(req, res) {
    try {
      const { input, encoding } = req.body;
      if (!input) return res.status(400).json({ error: 'Input is required' });

      const encoders = {
        base64: (s) => Buffer.from(s, 'utf8').toString('base64'),
        base64url: (s) => Buffer.from(s, 'utf8').toString('base64url'),
        url: (s) => encodeURIComponent(s),
        url_all: (s) => Array.from(Buffer.from(s, 'utf8')).map(b => '%' + b.toString(16).padStart(2, '0').toUpperCase()).join(''),
        html: (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;'),
        html_decimal: (s) => Array.from(s).map(c => `&#${c.charCodeAt(0)};`).join(''),
        html_hex: (s) => Array.from(s).map(c => `&#x${c.charCodeAt(0).toString(16)};`).join(''),
        hex: (s) => Buffer.from(s, 'utf8').toString('hex'),
        ascii_hex: (s) => Array.from(Buffer.from(s, 'utf8')).map(b => '\\x' + b.toString(16).padStart(2, '0')).join(''),
        unicode: (s) => Array.from(s).map(c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join(''),
        octal: (s) => Array.from(Buffer.from(s, 'utf8')).map(b => '\\' + b.toString(8).padStart(3, '0')).join(''),
        binary: (s) => Array.from(Buffer.from(s, 'utf8')).map(b => b.toString(2).padStart(8, '0')).join(' '),
        gzip: (s) => { const zlib = require('zlib'); return zlib.gzipSync(Buffer.from(s, 'utf8')).toString('base64'); },
        deflate: (s) => { const zlib = require('zlib'); return zlib.deflateSync(Buffer.from(s, 'utf8')).toString('base64'); },
      };

      const encoder = encoders[encoding];
      if (!encoder) return res.status(400).json({ error: `Unsupported encoding: ${encoding}`, supported: Object.keys(encoders) });

      res.json({ success: true, output: encoder(input), encoding });
    } catch (error) {
      logger.error('Decoder encode failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleDecoderDecode(req, res) {
    try {
      const { input, encoding } = req.body;
      if (!input) return res.status(400).json({ error: 'Input is required' });

      const decoders = {
        base64: (s) => Buffer.from(s, 'base64').toString('utf8'),
        base64url: (s) => Buffer.from(s, 'base64url').toString('utf8'),
        url: (s) => decodeURIComponent(s),
        html: (s) => s.replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
                       .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(parseInt(dec, 10)))
                       .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#x27;/g, "'"),
        hex: (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex').toString('utf8'),
        ascii_hex: (s) => Buffer.from(s.replace(/\\x/g, ''), 'hex').toString('utf8'),
        unicode: (s) => s.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))),
        octal: (s) => {
          const bytes = s.match(/\\(\d{1,3})/g);
          if (!bytes) return s;
          return Buffer.from(bytes.map(b => parseInt(b.slice(1), 8))).toString('utf8');
        },
        binary: (s) => {
          const bytes = s.trim().split(/\s+/);
          return Buffer.from(bytes.map(b => parseInt(b, 2))).toString('utf8');
        },
        gzip: (s) => { const zlib = require('zlib'); return zlib.gunzipSync(Buffer.from(s, 'base64')).toString('utf8'); },
        deflate: (s) => { const zlib = require('zlib'); return zlib.inflateSync(Buffer.from(s, 'base64')).toString('utf8'); },
      };

      const decoder = decoders[encoding];
      if (!decoder) return res.status(400).json({ error: `Unsupported encoding: ${encoding}`, supported: Object.keys(decoders) });

      res.json({ success: true, output: decoder(input), encoding });
    } catch (error) {
      logger.error('Decoder decode failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleDecoderHash(req, res) {
    try {
      const crypto = require('crypto');
      const { input, algorithm } = req.body;
      if (!input) return res.status(400).json({ error: 'Input is required' });

      const supported = ['md5', 'sha1', 'sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-512'];
      if (algorithm) {
        if (!supported.includes(algorithm)) return res.status(400).json({ error: `Unsupported algorithm: ${algorithm}`, supported });
        const hash = crypto.createHash(algorithm).update(input).digest('hex');
        res.json({ success: true, hash, algorithm });
      } else {
        const hashes = {};
        for (const algo of supported) {
          try { hashes[algo] = crypto.createHash(algo).update(input).digest('hex'); } catch { /* skip unsupported */ }
        }
        res.json({ success: true, hashes });
      }
    } catch (error) {
      logger.error('Decoder hash failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleSmartDecode(req, res) {
    try {
      const { input } = req.body;
      if (!input) return res.status(400).json({ error: 'Input is required' });

      const steps = [];
      let current = input;
      const maxDepth = 10;

      for (let i = 0; i < maxDepth; i++) {
        const trimmed = current.trim();

        if (/^[A-Za-z0-9+/]+=*$/.test(trimmed) && trimmed.length >= 4) {
          try {
            const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
            if (/^[\x20-\x7e\n\r\t]+$/.test(decoded) && decoded.length > 0) {
              steps.push({ encoding: 'base64', input: current, output: decoded });
              current = decoded;
              continue;
            }
          } catch { /* not valid base64 */ }
        }

        if (trimmed.includes('%')) {
          try {
            const decoded = decodeURIComponent(trimmed);
            if (decoded !== trimmed) {
              steps.push({ encoding: 'url', input: current, output: decoded });
              current = decoded;
              continue;
            }
          } catch { /* not valid url encoding */ }
        }

        if (/&#(x[0-9a-fA-F]+|\d+);/.test(trimmed)) {
          const decoded = trimmed
            .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
            .replace(/&#(\d+);/g, (_, dec) => String.fromCharCode(parseInt(dec, 10)));
          if (decoded !== trimmed) {
            steps.push({ encoding: 'html_entities', input: current, output: decoded });
            current = decoded;
            continue;
          }
        }

        if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0 && trimmed.length >= 4) {
          try {
            const decoded = Buffer.from(trimmed, 'hex').toString('utf8');
            if (/^[\x20-\x7e\n\r\t]+$/.test(decoded)) {
              steps.push({ encoding: 'hex', input: current, output: decoded });
              current = decoded;
              continue;
            }
          } catch { /* not valid hex */ }
        }

        break;
      }

      res.json({ success: true, original: input, final: current, steps, depth: steps.length });
    } catch (error) {
      logger.error('Smart decode failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  // --- Comparer ---

  handleComparerDiff(req, res) {
    try {
      const { item1, item2, mode } = req.body;
      if (!item1 || !item2) return res.status(400).json({ error: 'Both item1 and item2 are required' });

      const lines1 = item1.split('\n');
      const lines2 = item2.split('\n');

      if (mode === 'bytes') {
        const buf1 = Buffer.from(item1);
        const buf2 = Buffer.from(item2);
        const differences = [];
        const maxLen = Math.max(buf1.length, buf2.length);

        for (let i = 0; i < maxLen; i++) {
          const b1 = i < buf1.length ? buf1[i] : null;
          const b2 = i < buf2.length ? buf2[i] : null;
          if (b1 !== b2) {
            differences.push({ offset: i, byte1: b1 !== null ? b1.toString(16).padStart(2, '0') : null, byte2: b2 !== null ? b2.toString(16).padStart(2, '0') : null });
          }
        }

        return res.json({
          success: true,
          mode: 'bytes',
          size1: buf1.length,
          size2: buf2.length,
          differenceCount: differences.length,
          identical: differences.length === 0,
          differences: differences.slice(0, 500)
        });
      }

      const diffs = [];
      const maxLines = Math.max(lines1.length, lines2.length);

      for (let i = 0; i < maxLines; i++) {
        const l1 = i < lines1.length ? lines1[i] : null;
        const l2 = i < lines2.length ? lines2[i] : null;

        if (l1 === l2) {
          diffs.push({ line: i + 1, type: 'equal', content: l1 });
        } else if (l1 === null) {
          diffs.push({ line: i + 1, type: 'added', content: l2 });
        } else if (l2 === null) {
          diffs.push({ line: i + 1, type: 'removed', content: l1 });
        } else {
          diffs.push({ line: i + 1, type: 'modified', content1: l1, content2: l2 });
        }
      }

      const stats = {
        equal: diffs.filter(d => d.type === 'equal').length,
        modified: diffs.filter(d => d.type === 'modified').length,
        added: diffs.filter(d => d.type === 'added').length,
        removed: diffs.filter(d => d.type === 'removed').length,
      };

      res.json({
        success: true,
        mode: 'lines',
        identical: stats.modified === 0 && stats.added === 0 && stats.removed === 0,
        stats,
        diffs
      });
    } catch (error) {
      logger.error('Comparer diff failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleComparerAddItem(req, res) {
    const { label, content, source } = req.body;
    if (!content) return res.status(400).json({ error: 'Content is required' });

    if (!this.comparerItems) this.comparerItems = [];
    const item = {
      id: `cmp-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      label: label || `Item ${this.comparerItems.length + 1}`,
      content,
      source: source || 'manual',
      addedAt: new Date().toISOString(),
      size: Buffer.byteLength(content, 'utf8')
    };
    this.comparerItems.push(item);
    res.json({ success: true, item: { id: item.id, label: item.label, size: item.size, source: item.source } });
  }

  handleComparerGetItems(req, res) {
    const items = (this.comparerItems || []).map(i => ({
      id: i.id, label: i.label, size: i.size, source: i.source, addedAt: i.addedAt
    }));
    res.json({ success: true, items });
  }

  handleComparerClearItems(req, res) {
    this.comparerItems = [];
    res.json({ success: true });
  }

  // --- Sequencer ---

  handleSequencerCollect(req, res) {
    try {
      const { url, method, headers, body, tokenLocation, tokenName, count } = req.body;
      if (!url) return res.status(400).json({ error: 'URL is required' });

      const collectId = `seq-${Date.now()}`;
      const sampleCount = Math.min(count || 100, 1000);

      if (!this.sequencerResults) this.sequencerResults = {};
      this.sequencerResults[collectId] = { status: 'collecting', tokens: [], count: sampleCount, startedAt: Date.now() };

      res.json({ success: true, collectId, message: `Collecting ${sampleCount} tokens...` });

      this._collectSequencerTokens(collectId, { url, method: method || 'GET', headers: headers || {}, body, tokenLocation: tokenLocation || 'cookie', tokenName: tokenName || 'session' }, sampleCount)
        .catch(err => {
          logger.error(`Sequencer collection ${collectId} failed: ${err.message}`);
          if (this.sequencerResults[collectId]) {
            this.sequencerResults[collectId].status = 'error';
            this.sequencerResults[collectId].error = err.message;
          }
        });
    } catch (error) {
      logger.error('Sequencer collect failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async _collectSequencerTokens(collectId, config, count) {
    const tokens = [];

    for (let i = 0; i < count; i++) {
      if (!this.sequencerResults[collectId] || this.sequencerResults[collectId].status === 'cancelled') break;

      try {
        const options = {
          method: config.method,
          url: config.url,
          headers: { ...config.headers },
          data: config.body || undefined,
          validateStatus: () => true,
          timeout: 10000
        };
        delete options.headers['content-length'];
        delete options.headers['host'];

        const response = await axios(options);
        let token = null;

        if (config.tokenLocation === 'cookie') {
          const setCookie = response.headers['set-cookie'];
          if (setCookie) {
            const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
            for (const c of cookies) {
              const match = c.match(new RegExp(`${config.tokenName}=([^;]+)`));
              if (match) { token = match[1]; break; }
            }
          }
        } else if (config.tokenLocation === 'header') {
          token = response.headers[config.tokenName.toLowerCase()];
        } else if (config.tokenLocation === 'body') {
          const bodyStr = typeof response.data === 'string' ? response.data : JSON.stringify(response.data);
          const match = bodyStr.match(new RegExp(`"${config.tokenName}"\\s*[:=]\\s*"([^"]+)"`));
          if (match) token = match[1];
        }

        if (token) tokens.push(token);
      } catch { /* skip failed requests */ }

      if (this.sequencerResults[collectId]) {
        this.sequencerResults[collectId].tokens = tokens;
        this.sequencerResults[collectId].progress = Math.round(((i + 1) / count) * 100);
      }
    }

    if (this.sequencerResults[collectId]) {
      this.sequencerResults[collectId].status = 'complete';
      this.sequencerResults[collectId].completedAt = Date.now();
    }
  }

  handleSequencerAnalyze(req, res) {
    try {
      const { tokens, collectId } = req.body;

      let tokenList = tokens;
      if (collectId && this.sequencerResults && this.sequencerResults[collectId]) {
        tokenList = this.sequencerResults[collectId].tokens;
      }

      if (!tokenList || tokenList.length < 2) {
        return res.status(400).json({ error: 'At least 2 tokens required for analysis' });
      }

      const analysis = this._analyzeTokenRandomness(tokenList);
      res.json({ success: true, analysis });
    } catch (error) {
      logger.error('Sequencer analyze failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  _analyzeTokenRandomness(tokens) {
    const lengths = tokens.map(t => t.length);
    const uniqueTokens = new Set(tokens);

    const charFreq = {};
    let totalChars = 0;
    for (const token of tokens) {
      for (const c of token) {
        charFreq[c] = (charFreq[c] || 0) + 1;
        totalChars++;
      }
    }

    let entropy = 0;
    const charCount = Object.keys(charFreq).length;
    for (const count of Object.values(charFreq)) {
      const p = count / totalChars;
      if (p > 0) entropy -= p * Math.log2(p);
    }

    const maxEntropy = Math.log2(charCount || 1);
    const entropyScore = maxEntropy > 0 ? (entropy / maxEntropy) * 100 : 0;

    const positionAnalysis = [];
    const maxLen = Math.max(...lengths);
    for (let pos = 0; pos < Math.min(maxLen, 64); pos++) {
      const charsAtPos = {};
      let count = 0;
      for (const token of tokens) {
        if (pos < token.length) {
          const c = token[pos];
          charsAtPos[c] = (charsAtPos[c] || 0) + 1;
          count++;
        }
      }
      const uniqueAtPos = Object.keys(charsAtPos).length;
      positionAnalysis.push({
        position: pos,
        uniqueChars: uniqueAtPos,
        totalSamples: count,
        variability: count > 0 ? (uniqueAtPos / count) * 100 : 0
      });
    }

    let bitwiseBias = 0;
    let bitCount = 0;
    for (const token of tokens) {
      const buf = Buffer.from(token, 'utf8');
      for (const byte of buf) {
        for (let bit = 0; bit < 8; bit++) {
          if ((byte >> bit) & 1) bitwiseBias++;
          bitCount++;
        }
      }
    }
    const bitBalance = bitCount > 0 ? (bitwiseBias / bitCount) * 100 : 50;

    let rating;
    if (entropyScore >= 90 && uniqueTokens.size === tokens.length && Math.abs(bitBalance - 50) < 5) {
      rating = 'excellent';
    } else if (entropyScore >= 75 && uniqueTokens.size >= tokens.length * 0.95) {
      rating = 'good';
    } else if (entropyScore >= 50) {
      rating = 'fair';
    } else {
      rating = 'poor';
    }

    return {
      sampleSize: tokens.length,
      uniqueTokens: uniqueTokens.size,
      duplicateRate: ((tokens.length - uniqueTokens.size) / tokens.length) * 100,
      tokenLengths: { min: Math.min(...lengths), max: Math.max(...lengths), avg: lengths.reduce((a, b) => a + b, 0) / lengths.length },
      characterSet: { uniqueChars: charCount, totalChars },
      entropy: { bits: parseFloat(entropy.toFixed(4)), maxBits: parseFloat(maxEntropy.toFixed(4)), score: parseFloat(entropyScore.toFixed(2)) },
      bitBalance: { onesPercent: parseFloat(bitBalance.toFixed(2)), bias: parseFloat(Math.abs(bitBalance - 50).toFixed(2)) },
      positionAnalysis: positionAnalysis.slice(0, 32),
      rating,
      recommendation: rating === 'poor' ? 'Token generation is predictable — session fixation or prediction attacks may be feasible' :
                       rating === 'fair' ? 'Token randomness is suboptimal — further investigation recommended' :
                       rating === 'good' ? 'Token randomness is adequate for most purposes' :
                       'Token generation shows strong randomness characteristics'
    };
  }

  handleSequencerGetResults(req, res) {
    const { collectId } = req.query;
    if (collectId) {
      const result = (this.sequencerResults || {})[collectId];
      if (!result) return res.status(404).json({ error: 'Collection not found' });
      return res.json({ success: true, ...result, tokenCount: result.tokens.length });
    }
    const all = Object.entries(this.sequencerResults || {}).map(([id, r]) => ({
      collectId: id, status: r.status, tokenCount: r.tokens.length, progress: r.progress
    }));
    res.json({ success: true, collections: all });
  }

  // --- Active Scan Policies ---

  handleGetScanPolicies(req, res) {
    if (!this.scanPolicies) {
      this.scanPolicies = [
        {
          id: 'default', name: 'Default Policy', description: 'Standard active scan checks',
          checks: {
            xss: { enabled: true, strength: 'medium', threshold: 'medium' },
            sqli: { enabled: true, strength: 'medium', threshold: 'medium' },
            cmdi: { enabled: true, strength: 'medium', threshold: 'medium' },
            pathTraversal: { enabled: true, strength: 'medium', threshold: 'medium' },
            ssti: { enabled: true, strength: 'low', threshold: 'medium' },
            ssrf: { enabled: true, strength: 'low', threshold: 'medium' },
            xxe: { enabled: true, strength: 'medium', threshold: 'medium' },
            openRedirect: { enabled: true, strength: 'medium', threshold: 'low' },
            headerInjection: { enabled: true, strength: 'low', threshold: 'low' },
            cors: { enabled: true, strength: 'medium', threshold: 'low' },
          }
        }
      ];
    }
    res.json({ success: true, policies: this.scanPolicies });
  }

  handleCreateScanPolicy(req, res) {
    const { name, description, checks } = req.body;
    if (!name) return res.status(400).json({ error: 'Policy name is required' });
    if (!this.scanPolicies) this.scanPolicies = [];

    const policy = {
      id: `policy-${Date.now()}`,
      name,
      description: description || '',
      checks: checks || {},
      createdAt: new Date().toISOString()
    };
    this.scanPolicies.push(policy);
    res.json({ success: true, policy });
  }

  handleUpdateScanPolicy(req, res) {
    const { id } = req.params;
    const { name, description, checks } = req.body;
    if (!this.scanPolicies) return res.status(404).json({ error: 'No policies exist' });

    const idx = this.scanPolicies.findIndex(p => p.id === id);
    if (idx === -1) return res.status(404).json({ error: 'Policy not found' });

    if (name) this.scanPolicies[idx].name = name;
    if (description !== undefined) this.scanPolicies[idx].description = description;
    if (checks) this.scanPolicies[idx].checks = { ...this.scanPolicies[idx].checks, ...checks };

    res.json({ success: true, policy: this.scanPolicies[idx] });
  }

  handleDeleteScanPolicy(req, res) {
    const { id } = req.params;
    if (id === 'default') return res.status(400).json({ error: 'Cannot delete default policy' });
    if (!this.scanPolicies) return res.status(404).json({ error: 'No policies exist' });

    this.scanPolicies = this.scanPolicies.filter(p => p.id !== id);
    res.json({ success: true });
  }

  handleActiveScan(req, res) {
    try {
      const { historyId, url, policyId, insertionPoints } = req.body;
      if (!url && !historyId) return res.status(400).json({ error: 'URL or historyId is required' });

      if (this.activeScanRunning) {
        return res.status(409).json({ error: 'An active scan is already running' });
      }

      const scanId = `ascan-${Date.now()}`;
      this.activeScanRunning = scanId;
      this.activeScanResults = { scanId, status: 'running', findings: [], progress: 0, startedAt: Date.now() };

      const policy = (this.scanPolicies || []).find(p => p.id === (policyId || 'default'));

      res.json({ success: true, scanId, message: 'Active scan started' });

      this._runActiveScan(scanId, { historyId, url, policy, insertionPoints })
        .catch(err => {
          logger.error(`Active scan ${scanId} failed: ${err.message}`);
          if (this.activeScanResults) this.activeScanResults.status = 'error';
        })
        .finally(() => { this.activeScanRunning = null; });
    } catch (error) {
      logger.error('Active scan start failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  async _runActiveScan(scanId, config) {
    const targetUrl = config.url;
    if (!targetUrl) return;

    const policy = config.policy || { checks: { xss: { enabled: true }, sqli: { enabled: true } } };
    const checks = policy.checks || {};

    const payloads = {
      xss: ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "'-alert(1)-'", '<svg/onload=alert(1)>'],
      sqli: ["' OR '1'='1", "1' AND '1'='1", "1; DROP TABLE--", "' UNION SELECT NULL--", "1' OR SLEEP(5)--"],
      cmdi: ['; id', '| whoami', '`id`', '$(id)', '; cat /etc/passwd'],
      pathTraversal: ['../../../etc/passwd', '..\\..\\..\\windows\\system32\\drivers\\etc\\hosts', '....//....//etc/passwd'],
      ssti: ['{{7*7}}', '${7*7}', '<%= 7*7 %>', '#{7*7}'],
      ssrf: ['http://127.0.0.1', 'http://localhost:80', 'http://[::1]'],
    };

    let totalChecks = 0;
    let completed = 0;

    for (const [checkType, checkConfig] of Object.entries(checks)) {
      if (checkConfig.enabled && payloads[checkType]) {
        totalChecks += payloads[checkType].length;
      }
    }

    for (const [checkType, checkConfig] of Object.entries(checks)) {
      if (!checkConfig.enabled || !payloads[checkType]) continue;
      if (this.activeScanRunning !== scanId) break;

      for (const payload of payloads[checkType]) {
        if (this.activeScanRunning !== scanId) break;

        try {
          const testUrl = targetUrl.includes('?')
            ? targetUrl.replace(/=([^&]*)/g, `=${encodeURIComponent(payload)}`)
            : `${targetUrl}?test=${encodeURIComponent(payload)}`;

          const response = await axios.get(testUrl, { validateStatus: () => true, timeout: 10000 });
          const responseBody = typeof response.data === 'string' ? response.data : JSON.stringify(response.data);

          let finding = null;
          if (checkType === 'xss' && responseBody.includes(payload)) {
            finding = { type: 'xss', severity: 'high', title: 'Reflected XSS', payload, evidence: 'Payload reflected in response body' };
          } else if (checkType === 'sqli' && (responseBody.includes('error') || responseBody.includes('syntax') || response.status === 500)) {
            finding = { type: 'sqli', severity: 'high', title: 'Potential SQL Injection', payload, evidence: 'Error response suggests SQL processing' };
          } else if (checkType === 'ssti' && responseBody.includes('49')) {
            finding = { type: 'ssti', severity: 'critical', title: 'Server-Side Template Injection', payload, evidence: 'Template expression evaluated (49 found in response)' };
          }

          if (finding) {
            finding.url = testUrl;
            finding.status = response.status;
            this.activeScanResults.findings.push(finding);
            this.io.to('proxy').emit('proxy:active-scan:finding', { scanId, finding });
          }
        } catch { /* skip failed requests */ }

        completed++;
        if (this.activeScanResults) {
          this.activeScanResults.progress = totalChecks > 0 ? Math.round((completed / totalChecks) * 100) : 100;
        }
        this.io.to('proxy').emit('proxy:active-scan:progress', {
          progress: this.activeScanResults.progress,
          findings: this.activeScanResults.findings
        });
      }
    }

    if (this.activeScanResults) {
      this.activeScanResults.status = this.activeScanRunning === scanId ? 'complete' : 'cancelled';
      this.activeScanResults.completedAt = Date.now();
      this.io.to('proxy').emit('proxy:active-scan:complete', { scanId, findingCount: this.activeScanResults.findings.length });
      this.io.to('proxy').emit('proxy:active-scan:progress', {
        progress: 100,
        findings: this.activeScanResults.findings
      });
    }
  }

  handleActiveScanStatus(req, res) {
    if (!this.activeScanResults) return res.json({ success: true, status: 'idle' });
    res.json({
      success: true,
      scanId: this.activeScanResults.scanId,
      status: this.activeScanResults.status,
      progress: this.activeScanResults.progress,
      findingCount: this.activeScanResults.findings.length,
      findings: this.activeScanResults.findings
    });
  }

  handleActiveScanStop(req, res) {
    if (!this.activeScanRunning) return res.status(400).json({ error: 'No active scan running' });
    this.activeScanRunning = null;
    res.json({ success: true, message: 'Active scan stopping...' });
  }

  // --- Extensions & BChecks & DOM ---

  async handleGetExtensions(req, res) {
    try {
      const sessionId = req.activeSessionId;
      if (sessionId) {
        const dbStates = await this.db.query(
          'SELECT extension_id, enabled, config FROM proxy_extension_state WHERE session_id = $1',
          [sessionId]
        );
        const stateMap = new Map(dbStates.rows.map(r => [r.extension_id, r]));
        const merged = this.extensions.map(ext => ({
          ...ext,
          enabled: stateMap.has(ext.id) ? stateMap.get(ext.id).enabled : ext.enabled,
          config: stateMap.has(ext.id) ? stateMap.get(ext.id).config : {}
        }));
        return res.json(merged);
      }
      res.json(this.extensions);
    } catch (error) {
      logger.warn('Failed to load extension states from DB, returning defaults', { error: error.message });
      res.json(this.extensions);
    }
  }

  async handleUpdateExtension(req, res) {
    const { id, enabled } = req.body;
    const ext = this.extensions.find(e => e.id === id);
    if (!ext) return res.status(404).json({ error: 'Extension not found' });
    ext.enabled = enabled;
    try {
      const sessionId = req.activeSessionId;
      if (sessionId) {
        await this.db.query(
          `INSERT INTO proxy_extension_state (extension_id, enabled, session_id, updated_at)
           VALUES ($1, $2, $3, NOW())
           ON CONFLICT (extension_id, session_id) DO UPDATE SET enabled = $2, updated_at = NOW()`,
          [id, enabled, sessionId]
        );
      }
    } catch (error) {
      logger.warn('Failed to persist extension state', { error: error.message });
    }
    res.json({ success: true, extension: ext });
  }

  handleGetBChecks(req, res) {
    res.json(this.bchecks);
  }

  handleUpdateBCheck(req, res) {
    const { action, check } = req.body;
    if (action === 'add') {
      const newCheck = { ...check, id: `bcheck-${Date.now()}` };
      this.bchecks.push(newCheck);
      res.json({ success: true, check: newCheck });
    } else if (action === 'update') {
      const idx = this.bchecks.findIndex(c => c.id === check.id);
      if (idx !== -1) {
        this.bchecks[idx] = check;
        res.json({ success: true, check });
      } else {
        res.status(404).json({ error: 'Check not found' });
      }
    } else if (action === 'delete') {
      this.bchecks = this.bchecks.filter(c => c.id !== check.id);
      res.json({ success: true });
    } else {
      res.status(400).json({ error: 'Invalid action' });
    }
  }

  // --- Extension Execution Pipeline ---

  async handleExecuteExtension(req, res) {
    const { extensionId, target } = req.body;
    if (!extensionId || !target) return res.status(400).json({ error: 'extensionId and target are required' });
    const ext = this.extensions.find(e => e.id === extensionId);
    if (!ext) return res.status(404).json({ error: 'Extension not found' });

    const startTime = Date.now();
    let findings = [];

    try {
      switch (extensionId) {
        case 'jwt-decoder':
          findings = await this._runJwtDecoder(target);
          break;
        case 'cors-scanner':
          findings = await this._runCorsScanner(target);
          break;
        case 'auth-analyzer':
          findings = await this._runAuthAnalyzer(target, req.activeSessionId);
          break;
        case 'param-miner':
          findings = await this._runParamMiner(target);
          break;
        case 'csp-evaluator':
          findings = await this._runCspEvaluator(target);
          break;
        case 'retire-js':
          findings = await this._runRetireJs(target);
          break;
        default:
          return res.json({ success: true, findings: [], message: `Extension '${ext.name}' runs passively during proxy interception and does not support standalone execution` });
      }

      const duration = Date.now() - startTime;
      try {
        await this.db.query(
          `INSERT INTO proxy_scan_results (scan_type, scan_name, target_url, findings, duration_ms, session_id)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          ['extension', ext.name, target, JSON.stringify(findings), duration, req.activeSessionId || 'default']
        );
      } catch (dbErr) {
        logger.warn('Failed to persist extension results', { error: dbErr.message });
      }

      res.json({ success: true, findings, duration });
    } catch (error) {
      logger.error(`Extension execution failed: ${extensionId}`, { error: error.message });
      res.status(500).json({ error: `Extension execution failed: ${error.message}` });
    }
  }

  async _runJwtDecoder(target) {
    const findings = [];
    const jwtRegex = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g;
    let content = target;

    if (target.match(/^\d+$/)) {
      const result = await this.db.query('SELECT request_headers, request_body, response_headers, response_body FROM proxy_history WHERE id = $1', [target]);
      if (result.rows.length > 0) {
        const row = result.rows[0];
        content = [row.request_headers, row.request_body, row.response_headers, row.response_body].filter(Boolean).join(' ');
      }
    }

    const matches = content.match(jwtRegex) || [];
    for (const token of matches) {
      try {
        const parts = token.split('.');
        const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
        const finding = { name: 'JWT Token Found', severity: 'info', detail: `Algorithm: ${header.alg}`, token: token.substring(0, 50) + '...', header, payload };

        if (header.alg === 'none' || header.alg === 'None') {
          finding.severity = 'high';
          finding.name = 'JWT with Algorithm None';
          finding.detail = 'Token uses alg:none — signature not verified';
        } else if (header.alg === 'HS256' && header.typ === 'JWT') {
          finding.severity = 'medium';
          finding.detail = 'HS256 — verify secret key strength';
        }

        if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
          findings.push({ name: 'Expired JWT', severity: 'low', detail: `Expired at ${new Date(payload.exp * 1000).toISOString()}`, token: token.substring(0, 50) + '...' });
        }
        findings.push(finding);
      } catch (parseErr) {
        logger.warn('Failed to parse JWT token', { error: parseErr.message });
      }
    }
    if (matches.length === 0) {
      findings.push({ name: 'No JWT Tokens Found', severity: 'info', detail: 'No JWT tokens detected in the target content' });
    }
    return findings;
  }

  async _runCorsScanner(targetUrl) {
    const findings = [];
    const origins = ['https://evil.com', 'null', `https://sub.${new URL(targetUrl).hostname}`, 'https://attacker.com'];
    const https = require('https');
    const http = require('http');

    for (const origin of origins) {
      try {
        const response = await new Promise((resolve, reject) => {
          const parsedUrl = new URL(targetUrl);
          const client = parsedUrl.protocol === 'https:' ? https : http;
          const req = client.request({
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method: 'GET',
            headers: { 'Origin': origin, 'User-Agent': 'HOG-CORS-Scanner/1.0' },
            timeout: 10000,
            rejectUnauthorized: false
          }, (res) => {
            let body = '';
            res.on('data', chunk => body += chunk);
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
          });
          req.on('error', reject);
          req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
          req.end();
        });

        const acao = response.headers['access-control-allow-origin'];
        const acac = response.headers['access-control-allow-credentials'];
        if (acao) {
          if (acao === '*' && acac === 'true') {
            findings.push({ name: 'CORS Wildcard with Credentials', severity: 'high', detail: `Origin: ${origin} → ACAO: *, ACAC: true`, host: targetUrl });
          } else if (acao === origin) {
            findings.push({ name: 'CORS Origin Reflected', severity: acac === 'true' ? 'high' : 'medium', detail: `Origin '${origin}' reflected in ACAO${acac === 'true' ? ' with credentials' : ''}`, host: targetUrl });
          } else if (acao === 'null') {
            findings.push({ name: 'CORS Null Origin Allowed', severity: 'medium', detail: 'null origin accepted — exploitable via sandboxed iframe', host: targetUrl });
          }
        }
      } catch (err) {
        logger.warn(`CORS scan failed for origin ${origin}`, { error: err.message });
      }
    }
    if (findings.length === 0) {
      findings.push({ name: 'No CORS Misconfiguration', severity: 'info', detail: 'No exploitable CORS configurations found' });
    }
    return findings;
  }

  async _runAuthAnalyzer(target, sessionId) {
    const findings = [];
    const authHeaders = ['authorization', 'x-api-key', 'x-auth-token'];
    const authCookies = ['session', 'token', 'jwt', 'auth', 'phpsessid', 'jsessionid', 'sid', 'connect.sid'];

    const result = await this.db.query(
      `SELECT id, url, host, path, request_headers, response_status
       FROM proxy_history WHERE session_id = $1 ORDER BY timestamp DESC LIMIT 100`,
      [sessionId || 'default']
    );

    const tokenMap = new Map();
    for (const row of result.rows) {
      const headers = typeof row.request_headers === 'string' ? JSON.parse(row.request_headers || '{}') : (row.request_headers || {});
      for (const h of authHeaders) {
        if (headers[h]) {
          const key = `${h}:${headers[h]}`;
          if (!tokenMap.has(key)) tokenMap.set(key, []);
          tokenMap.get(key).push({ url: row.url, status: row.response_status });
        }
      }
      const cookieStr = headers['cookie'] || '';
      for (const name of authCookies) {
        const match = cookieStr.match(new RegExp(`${name}=([^;]+)`));
        if (match) {
          const key = `cookie:${name}:${match[1].substring(0, 20)}`;
          if (!tokenMap.has(key)) tokenMap.set(key, []);
          tokenMap.get(key).push({ url: row.url, status: row.response_status });
        }
      }
    }

    for (const [tokenKey, usages] of tokenMap) {
      const parts = tokenKey.split(':');
      findings.push({
        name: 'Auth Token Detected',
        severity: usages.length > 5 ? 'info' : 'low',
        detail: `${parts[0]}:${parts[1]} used across ${usages.length} request(s)`,
        evidence: usages.slice(0, 5).map(u => u.url).join(', ')
      });
    }
    if (findings.length === 0) {
      findings.push({ name: 'No Auth Tokens Detected', severity: 'info', detail: `Analyzed ${result.rows.length} requests — no auth tokens found` });
    }
    return findings;
  }

  async _runParamMiner(targetUrl) {
    const findings = [];
    const hiddenParams = ['debug', 'test', 'admin', 'internal', 'source', '_method', 'callback', 'redirect', 'next', 'url', 'path', 'file', 'template', 'config', 'verbose'];
    const https = require('https');
    const http = require('http');

    let baselineLength = 0;
    let baselineStatus = 0;
    try {
      const baseline = await this._httpGet(targetUrl);
      baselineLength = baseline.body.length;
      baselineStatus = baseline.status;
    } catch (err) {
      return [{ name: 'Param Miner Error', severity: 'info', detail: `Could not reach target: ${err.message}` }];
    }

    for (const param of hiddenParams) {
      try {
        const separator = targetUrl.includes('?') ? '&' : '?';
        const testUrl = `${targetUrl}${separator}${param}=1`;
        const response = await this._httpGet(testUrl);
        const lengthDiff = Math.abs(response.body.length - baselineLength);

        if (response.status !== baselineStatus || lengthDiff > 50) {
          findings.push({
            name: 'Hidden Parameter Found',
            severity: response.status !== baselineStatus ? 'medium' : 'low',
            detail: `Parameter '${param}' changes response (status: ${baselineStatus}→${response.status}, length diff: ${lengthDiff})`,
            host: targetUrl
          });
        }
      } catch (err) {
        logger.warn(`Param miner failed for ${param}`, { error: err.message });
      }
    }
    if (findings.length === 0) {
      findings.push({ name: 'No Hidden Parameters', severity: 'info', detail: `Tested ${hiddenParams.length} common parameter names — none affected the response` });
    }
    return findings;
  }

  async _runCspEvaluator(targetUrl) {
    const findings = [];
    try {
      const response = await this._httpGet(targetUrl);
      const csp = response.headers['content-security-policy'] || response.headers['content-security-policy-report-only'] || '';

      if (!csp) {
        findings.push({ name: 'Missing CSP Header', severity: 'medium', detail: 'No Content-Security-Policy header found', host: targetUrl });
        return findings;
      }

      const directives = {};
      csp.split(';').forEach(d => {
        const trimmed = d.trim();
        const parts = trimmed.split(/\s+/);
        if (parts.length >= 1) directives[parts[0]] = parts.slice(1);
      });

      if (!directives['default-src'] && !directives['script-src']) {
        findings.push({ name: 'Missing script-src', severity: 'medium', detail: 'No script-src or default-src directive', host: targetUrl });
      }

      const dangerousSources = ["'unsafe-inline'", "'unsafe-eval'", '*', 'data:', 'blob:'];
      for (const [directive, sources] of Object.entries(directives)) {
        for (const dangerous of dangerousSources) {
          if (sources.includes(dangerous)) {
            findings.push({
              name: `Dangerous CSP: ${dangerous}`,
              severity: dangerous === "'unsafe-eval'" || dangerous === "'unsafe-inline'" ? 'high' : 'medium',
              detail: `${directive} includes ${dangerous}`,
              host: targetUrl
            });
          }
        }
      }

      if (!directives['frame-ancestors']) {
        findings.push({ name: 'Missing frame-ancestors', severity: 'low', detail: 'No frame-ancestors directive — clickjacking possible if X-Frame-Options also missing', host: targetUrl });
      }
      if (!directives['form-action']) {
        findings.push({ name: 'Missing form-action', severity: 'low', detail: 'No form-action directive — form hijacking possible', host: targetUrl });
      }

      if (findings.length === 0) {
        findings.push({ name: 'CSP Looks Good', severity: 'info', detail: 'No obvious CSP weaknesses detected' });
      }
    } catch (error) {
      findings.push({ name: 'CSP Evaluation Error', severity: 'info', detail: error.message });
    }
    return findings;
  }

  async _runRetireJs(targetUrl) {
    const findings = [];
    const vulnerableLibs = [
      { name: 'jQuery', pattern: /jquery[.-]?(\d+\.\d+\.\d+)/i, maxSafe: '3.5.0' },
      { name: 'Angular', pattern: /angular[.-]?(\d+\.\d+\.\d+)/i, maxSafe: '1.6.9' },
      { name: 'Bootstrap', pattern: /bootstrap[.-]?(\d+\.\d+\.\d+)/i, maxSafe: '3.4.0' },
      { name: 'Lodash', pattern: /lodash[.-]?(\d+\.\d+\.\d+)/i, maxSafe: '4.17.21' },
      { name: 'Moment.js', pattern: /moment[.-]?(\d+\.\d+\.\d+)/i, maxSafe: null }
    ];

    try {
      const response = await this._httpGet(targetUrl);
      const scriptRegex = /<script[^>]+src=["']([^"']+)["']/gi;
      let match;
      const scripts = [];
      while ((match = scriptRegex.exec(response.body)) !== null) {
        scripts.push(match[1]);
      }

      const allContent = scripts.join(' ') + ' ' + response.body;
      for (const lib of vulnerableLibs) {
        const versionMatch = allContent.match(lib.pattern);
        if (versionMatch) {
          const version = versionMatch[1];
          const isVulnerable = lib.maxSafe === null || this._compareVersions(version, lib.maxSafe) < 0;
          findings.push({
            name: `${lib.name} ${version} Detected`,
            severity: isVulnerable ? 'medium' : 'info',
            detail: isVulnerable ? `${lib.name} ${version} has known vulnerabilities (safe: >= ${lib.maxSafe || 'deprecated'})` : `${lib.name} ${version} appears up to date`,
            host: targetUrl
          });
        }
      }

      if (findings.length === 0) {
        findings.push({ name: 'No Vulnerable Libraries', severity: 'info', detail: `Scanned ${scripts.length} script(s) — no known vulnerable versions detected` });
      }
    } catch (error) {
      findings.push({ name: 'Retire.js Scan Error', severity: 'info', detail: error.message });
    }
    return findings;
  }

  _compareVersions(a, b) {
    const pa = a.split('.').map(Number);
    const pb = b.split('.').map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const na = pa[i] || 0;
      const nb = pb[i] || 0;
      if (na < nb) return -1;
      if (na > nb) return 1;
    }
    return 0;
  }

  async _httpGet(url) {
    const https = require('https');
    const http = require('http');
    return new Promise((resolve, reject) => {
      const parsedUrl = new URL(url);
      const client = parsedUrl.protocol === 'https:' ? https : http;
      const req = client.request({
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
        path: parsedUrl.pathname + parsedUrl.search,
        method: 'GET',
        headers: { 'User-Agent': 'HOG-Scanner/1.0' },
        timeout: 10000,
        rejectUnauthorized: false
      }, (res) => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      });
      req.on('error', reject);
      req.on('timeout', () => { req.destroy(); reject(new Error('Request timeout')); });
      req.end();
    });
  }

  async handleRunPassiveExtensions(req, res) {
    const { requestId } = req.body;
    if (!requestId) return res.status(400).json({ error: 'requestId required' });

    try {
      const result = await this.db.query(
        'SELECT * FROM proxy_history WHERE id = $1', [requestId]
      );
      if (result.rows.length === 0) return res.status(404).json({ error: 'Request not found' });

      const row = result.rows[0];
      const content = [row.request_headers, row.request_body, row.response_headers, row.response_body].filter(Boolean).join(' ');
      const allFindings = {};

      for (const ext of this.extensions.filter(e => e.enabled)) {
        try {
          if (ext.id === 'jwt-decoder') {
            allFindings[ext.id] = await this._runJwtDecoder(requestId.toString());
          } else if (ext.id === 'csp-evaluator' && row.url) {
            allFindings[ext.id] = await this._runCspEvaluator(row.url);
          }
        } catch (err) {
          logger.warn(`Passive extension ${ext.id} failed`, { error: err.message });
          allFindings[ext.id] = [{ name: 'Error', severity: 'info', detail: err.message }];
        }
      }

      res.json({ success: true, findings: allFindings });
    } catch (error) {
      logger.error('Passive extension run failed', { error: error.message });
      res.status(500).json({ error: error.message });
    }
  }

  // --- BCheck Execution Engine ---

  parseBCheckDefinition(definition) {
    const result = { metadata: {}, defines: {}, runForEach: { variable: '', values: [] }, steps: [] };
    const lines = definition.split('\n');
    let currentBlock = null;
    let defineBuffer = '';

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.startsWith('metadata:')) { currentBlock = 'metadata'; continue; }
      if (trimmed.startsWith('define:')) { currentBlock = 'define'; continue; }
      if (trimmed.startsWith('run for each:')) { currentBlock = 'runforeach'; continue; }
      if (trimmed.startsWith('given request then:') || trimmed.startsWith('given response then:')) { currentBlock = 'steps'; continue; }

      if (currentBlock === 'metadata') {
        const kvMatch = trimmed.match(/^(\w+)\s*[:=]\s*["']?(.+?)["']?$/);
        if (kvMatch) result.metadata[kvMatch[1]] = kvMatch[2];
      } else if (currentBlock === 'define') {
        defineBuffer += line + '\n';
      } else if (currentBlock === 'runforeach') {
        const foreachMatch = trimmed.match(/^(\w+)\s*=\s*(.+)/);
        if (foreachMatch) {
          result.runForEach.variable = foreachMatch[1];
          const valStr = foreachMatch[2].trim();
          if (valStr.startsWith('[')) {
            try { result.runForEach.values = JSON.parse(valStr.replace(/'/g, '"')); } catch (e) {
              result.runForEach.values = valStr.replace(/[[]"']/g, '').split(',').map(v => v.trim()).filter(Boolean); // eslint-disable-line no-useless-escape
            }
          } else {
            result.runForEach.values = valStr.replace(/["']/g, '').split(',').map(v => v.trim()).filter(Boolean);
          }
        }
      } else if (currentBlock === 'steps') {
        result.steps.push(trimmed);
      }
    }

    const issueMatch = defineBuffer.match(/log_issue\s*=\s*\{([^}]+)\}/s);
    if (issueMatch) {
      const pairs = issueMatch[1].replace(/["']/g, '');
      const issueKv = pairs.match(/(\w+)\s*:\s*([^,\n]+)/g) || [];
      for (const kv of issueKv) {
        const [key, ...valParts] = kv.split(':');
        result.defines[key.trim()] = valParts.join(':').trim();
      }
    }
    return result;
  }

  async handleRunBCheck(req, res) {
    const { definition } = req.body;
    if (!definition) return res.status(400).json({ error: 'definition is required' });

    const startTime = Date.now();
    const sessionId = req.activeSessionId || 'default';
    const findings = [];
    let scannedHosts = 0;
    let checksRun = 0;

    try {
      const parsed = this.parseBCheckDefinition(definition);

      const hostsResult = await this.db.query(
        'SELECT DISTINCT host FROM proxy_history WHERE session_id = $1 AND host IS NOT NULL LIMIT 50',
        [sessionId]
      );
      const hosts = hostsResult.rows.map(r => r.host);
      scannedHosts = hosts.length;

      const sendSteps = parsed.steps.filter(s => s.startsWith('send request'));
      const conditionSteps = parsed.steps.filter(s => s.startsWith('if '));

      for (const host of hosts) {
        for (const value of (parsed.runForEach.values.length > 0 ? parsed.runForEach.values : ['/'])) {
          checksRun++;
          let method = 'GET';
          let path = value;

          for (const step of sendSteps) {
            const methodMatch = step.match(/method:\s*["']?(\w+)["']?/);
            const pathMatch = step.match(/path:\s*\{?(\w+)\}?/);
            if (methodMatch) method = methodMatch[1];
            if (pathMatch) {
              path = pathMatch[1] === parsed.runForEach.variable ? value : pathMatch[1];
            }
          }

          try {
            const protocol = host.includes('localhost') ? 'http' : 'https';
            const targetUrl = `${protocol}://${host}${path}`;
            const response = await this._httpGet(targetUrl);

            for (const cond of conditionSteps) {
              const condMatch = cond.match(/if\s+["'](.+?)["']\s+in\s+\{check\.response\.(\w+)\}/);
              if (condMatch) {
                const searchStr = condMatch[1];
                const field = condMatch[2];
                let content = '';
                if (field === 'body') content = response.body;
                else if (field === 'headers') content = JSON.stringify(response.headers);
                else if (field === 'status') content = String(response.status);

                if (content.includes(searchStr)) {
                  findings.push({
                    issue: parsed.defines.issue || 'BCheck Finding',
                    severity: parsed.defines.severity || 'Medium',
                    host: host,
                    path: path,
                    evidence: `Matched '${searchStr}' in response ${field}`,
                    name: parsed.metadata.name || 'BCheck Result'
                  });
                }
              }
            }
          } catch (reqErr) {
            logger.warn(`BCheck request failed: ${host}${path}`, { error: reqErr.message });
          }
        }
      }

      const duration = Date.now() - startTime;

      try {
        await this.db.query(
          `INSERT INTO proxy_scan_results (scan_type, scan_name, findings, duration_ms, session_id)
           VALUES ($1, $2, $3, $4, $5)`,
          ['bcheck', parsed.metadata.name || 'Custom BCheck', JSON.stringify(findings), duration, sessionId]
        );
      } catch (dbErr) {
        logger.warn('Failed to persist BCheck results', { error: dbErr.message });
      }

      res.json({ success: true, results: { definition: parsed.metadata.name || 'Custom Check', findings, scannedHosts, checksRun, duration } });
    } catch (error) {
      logger.error('BCheck execution failed', { error: error.message });
      res.status(500).json({ error: `BCheck execution failed: ${error.message}` });
    }
  }

  async handleDomFetch(req, res) {
    try {
      const { url } = req.body;
      if (!url) return res.status(400).json({ error: 'URL is required' });

      // Use axios to fetch the raw HTML
      const response = await axios.get(url, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        },
        timeout: 10000,
        validateStatus: () => true
      });

      res.json({
        html: response.data,
        status: response.status,
        headers: response.headers
      });
    } catch (error) {
      logger.error('DOM fetch failed', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  }

  handleIpcMessage(msg) {
    switch (msg.type) {
      case 'STARTED':
        this.proxyStatus.running = true;
        this.proxyStatus.port = msg.port;
        this.io.to('proxy').emit('proxy:started', { port: msg.port });
        logger.info(`Proxy started on port ${msg.port}`);
        break;
      case 'STOPPED':
        this.proxyStatus.running = false;
        this.io.to('proxy').emit('proxy:stopped');
        logger.info('Proxy stopped');
        break;
      case 'ERROR':
        logger.error('Proxy error', msg.message);
        this.io.to('proxy').emit('proxy:error', { message: msg.message });
        break;
      case 'REQUEST_LOG':
        this.proxyStatus.requestCount++;
        this.io.to('proxy').emit('proxy:request', msg.data);
        break;
      case 'INTERCEPT_HIT':
        this.io.to('proxy').emit('proxy:intercept', {
            requestId: msg.requestId,
            data: msg.data
        });
        break;
      case 'RESPONSE_INTERCEPT_HIT':
        this.io.to('proxy').emit('proxy:response-intercept', {
            requestId: msg.requestId,
            data: msg.data
        });
        break;
      case 'WS_MESSAGE':
        this.io.to('proxy').emit('proxy:websocket', {
          wsId: msg.wsId,
          direction: msg.direction,
          data: msg.data,
          isBinary: msg.isBinary
        });
        break;
      case 'LOG': {
        const meta = msg.data || {};
        if (msg.level === 'ERROR') logger.error(msg.message, meta);
        else if (msg.level === 'WARN') logger.warn(msg.message, meta);
        else logger.info(msg.message, meta);
        break;
      }
    }
  }
}

module.exports = ProxyManager;
