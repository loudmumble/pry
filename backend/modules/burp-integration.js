const express = require('express');
const { v4: uuidv4 } = require('uuid');
const http = require('http');
const https = require('https');
const { XMLParser } = require('fast-xml-parser');
const { createModuleLogger } = require('./logger');
const InteractshClient = require('./interactsh-client');
const logger = createModuleLogger('burp-integration');

class BurpIntegration {
  constructor(options = {}) {
    this.db = options.db || null;
    this.io = options.io || null;
    this.router = express.Router();
    this.activeConnections = new Map();
    this.interactshClient = new InteractshClient();
    this.xmlParser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: '@_' });
    this.setupRoutes();
    this.schedulerInterval = null;
    this.startScheduler();
    this.initializeInteractsh();
  }

  async initializeInteractsh() {
    try {
      await this.interactshClient.register();
      logger.info('Interactsh client initialized');
      this.startInteractshPolling();
    } catch (error) {
      logger.warn('Interactsh initialization deferred — server unreachable, OOB features available on-demand', { error: error.message });
      // Not fatal — OOB routes will attempt lazy registration when called
    }
  }

  /**
   * Ensures the Interactsh client is registered before use.
   * Lazy-registers if the startup registration failed.
   */
  async ensureInteractshRegistered() {
    if (this.interactshClient.registered) return;
    await this.interactshClient.register();
    this.startInteractshPolling();
    logger.info('Interactsh client lazy-registered on demand');
  }

  startInteractshPolling() {
    setInterval(async () => {
      try {
        const interactions = await this.interactshClient.poll();
        if (interactions && interactions.length > 0) {
          for (const interaction of interactions) {
            await this.handleInteractshInteraction(interaction);
          }
        }
      } catch (error) {
        logger.error('Interactsh poll error', { error: error.message });
      }
    }, 10000);
  }

  async handleInteractshInteraction(interaction) {
    try {
      const result = await this.db.query(
        'SELECT * FROM interactsh_sessions WHERE correlation_id = $1',
        [this.interactshClient.correlationId]
      );
      
      const session = result.rows[0];
      if (session) {
        await this.db.query(
          `INSERT INTO interactsh_interactions 
           (interactsh_session_id, protocol, full_id, raw_request, raw_response, remote_address, timestamp, session_id)
           VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7)`,
          [
            session.id, 
            interaction.protocol, 
            interaction['full-id'], 
            interaction['raw-request'], 
            interaction['raw-response'], 
            interaction['remote-address'],
            session.session_id
          ]
        );

        await this.db.query(
          'UPDATE interactsh_sessions SET interaction_count = interaction_count + 1, last_poll_at = NOW() WHERE id = $1',
          [session.id]
        );

        this.io.to(`session-${session.session_id}`).emit('interactsh-interaction', {
          sessionId: session.id,
          interaction
        });
      }
    } catch (error) {
      logger.error('Error handling interaction', { error: error.message });
    }
  }

  setupRoutes() {
    this.router.use((req, res, next) => {
      if (!req.activeSessionId) {
        logger.warn('No active session ID found in request');
      }
      next();
    });

    this.router.post('/connections', async (req, res) => {
      try {
        const { url, apiKey, name } = req.body;
        const result = await this.db.query(
          `INSERT INTO burp_connections (name, url, api_key, session_id) 
           VALUES ($1, $2, $3, $4) RETURNING *`,
          [name, url, apiKey, req.activeSessionId]
        );
        res.json({ success: true, connection: result.rows[0] });
      } catch (error) {
        logger.error('Create connection failed', { error: error.message });
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/connections', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_connections WHERE session_id = $1 ORDER BY created_at DESC',
          [req.activeSessionId]
        );
        res.json({ success: true, connections: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/connections/:id', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_connections WHERE id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        if (result.rows.length === 0) return res.status(404).json({ error: 'Connection not found' });
        res.json({ success: true, connection: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.put('/connections/:id', async (req, res) => {
      try {
        const { url, apiKey, name, auto_sync, sync_interval_ms } = req.body;
        const result = await this.db.query(
          `UPDATE burp_connections 
           SET url = COALESCE($1, url), api_key = COALESCE($2, api_key), 
               name = COALESCE($3, name), auto_sync = COALESCE($4, auto_sync),
               sync_interval_ms = COALESCE($5, sync_interval_ms), updated_at = NOW()
           WHERE id = $6 AND session_id = $7 RETURNING *`,
          [url, apiKey, name, auto_sync, sync_interval_ms, req.params.id, req.activeSessionId]
        );
        
        const connection = result.rows[0];
        if (connection && auto_sync !== undefined) {
           this.handleAutoSyncChange(connection);
        }

        // When enabling auto_sync, test the connection and update status
        if (connection && auto_sync === true) {
          try {
            await this.makeBurpRequest(connection, 'GET', '/v0.1/knowledge_base/issue_definitions');
            await this.db.query('UPDATE burp_connections SET status = $1, last_checked_at = NOW() WHERE id = $2', ['connected', connection.id]);
            connection.status = 'connected';
          } catch (testError) {
            await this.db.query('UPDATE burp_connections SET status = $1, last_checked_at = NOW() WHERE id = $2', ['error', connection.id]);
            connection.status = 'error';
          }
        }

        res.json({ success: true, connection });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.delete('/connections/:id', async (req, res) => {
      try {
        await this.stopAutoSync(req.params.id);
        await this.db.query('DELETE FROM burp_connections WHERE id = $1 AND session_id = $2', [req.params.id, req.activeSessionId]);
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/connections/:id/test', async (req, res) => {
      try {
        const conn = await this.getConnection(req.params.id, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        await this.makeBurpRequest(conn, 'GET', '/v0.1/knowledge_base/issue_definitions');
        
        await this.db.query('UPDATE burp_connections SET status = $1, last_checked_at = NOW() WHERE id = $2', ['connected', conn.id]);
        res.json({ success: true, status: 'connected' });
      } catch (error) {
        await this.db.query('UPDATE burp_connections SET status = $1, last_checked_at = NOW() WHERE id = $2', ['error', req.params.id]);
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/connections/:id/sync/start', async (req, res) => {
      try {
        const conn = await this.getConnection(req.params.id, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        await this.db.query('UPDATE burp_connections SET auto_sync = true WHERE id = $1', [conn.id]);
        conn.auto_sync = true;
        this.handleAutoSyncChange(conn);
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/connections/:id/sync/stop', async (req, res) => {
      try {
        await this.db.query('UPDATE burp_connections SET auto_sync = false WHERE id = $1 AND session_id = $2', [req.params.id, req.activeSessionId]);
        this.stopAutoSync(req.params.id);
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/scans', async (req, res) => {
      try {
        const { connectionId, targetUrls, config } = req.body;
        const conn = await this.getConnection(connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });

        const scanConfigs = Array.isArray(config) ? config : [];
        const burpPayload = {
          urls: targetUrls,
          scan_configurations: scanConfigs,
        };

        const burpResponse = await this.makeBurpRequest(conn, 'POST', '/v0.1/scan', burpPayload);
        const locationHeader = burpResponse.headers && burpResponse.headers.location;
        const taskId = locationHeader
          ? locationHeader.split('/').pop()
          : (burpResponse.data && burpResponse.data.task_id) || 'unknown';

        const result = await this.db.query(
          `INSERT INTO burp_scans (connection_id, burp_task_id, target_urls, scan_config, session_id, started_at, status)
           VALUES ($1, $2, $3, $4, $5, NOW(), 'running') RETURNING *`,
          [connectionId, taskId, JSON.stringify(targetUrls), JSON.stringify(scanConfigs), req.activeSessionId]
        );

        res.json({ success: true, scan: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: error.message || 'Internal server error' });
      }
    });

    this.router.get('/scans', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_scans WHERE session_id = $1 ORDER BY created_at DESC',
          [req.activeSessionId]
        );
        res.json({ success: true, scans: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/scans/:id', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_scans WHERE id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        if (result.rows.length === 0) return res.status(404).json({ error: 'Scan not found' });
        res.json({ success: true, scan: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/scans/:id/findings', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_findings WHERE scan_id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        res.json({ success: true, findings: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/scans/:id/stop', async (req, res) => {
      try {
        await this.db.query(
          "UPDATE burp_scans SET status = 'cancelled', completed_at = NOW() WHERE id = $1 AND session_id = $2",
          [req.params.id, req.activeSessionId]
        );
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/findings', async (req, res) => {
      try {
        const { severity, connectionId, scanId, search } = req.query;
        let query = 'SELECT * FROM burp_findings WHERE session_id = $1';
        const params = [req.activeSessionId];
        let paramIdx = 2;

        if (severity) {
          query += ` AND severity = $${paramIdx++}`;
          params.push(severity);
        }
        if (connectionId) {
          query += ` AND connection_id = $${paramIdx++}`;
          params.push(connectionId);
        }
        if (scanId) {
          query += ` AND scan_id = $${paramIdx++}`;
          params.push(scanId);
        }
        if (search) {
          query += ` AND (name ILIKE $${paramIdx} OR description ILIKE $${paramIdx})`;
          params.push(`%${search}%`);
          paramIdx++;
        }

        query += ' ORDER BY created_at DESC';
        
        const result = await this.db.query(query, params);
        res.json({ success: true, findings: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/findings/:id', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_findings WHERE id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        if (result.rows.length === 0) return res.status(404).json({ error: 'Finding not found' });
        res.json({ success: true, finding: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/findings/:id/sync-to-intel', async (req, res) => {
      try {
        const findingResult = await this.db.query(
          'SELECT * FROM burp_findings WHERE id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        if (findingResult.rows.length === 0) return res.status(404).json({ error: 'Finding not found' });
        
        const finding = findingResult.rows[0];
        const intelId = await this.syncFindingToIntel(finding);
        
        await this.db.query('UPDATE burp_findings SET synced_to_intel = true, intel_id = $1 WHERE id = $2', [intelId, finding.id]);
        
        res.json({ success: true, intelId });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/findings/bulk-sync', async (req, res) => {
      try {
        const { findingIds } = req.body;
        if (!Array.isArray(findingIds)) return res.status(400).json({ error: 'findingIds must be array' });
        
        let syncedCount = 0;
        for (const id of findingIds) {
           const findingResult = await this.db.query(
            'SELECT * FROM burp_findings WHERE id = $1 AND session_id = $2',
            [id, req.activeSessionId]
          );
          if (findingResult.rows.length > 0) {
            const finding = findingResult.rows[0];
            const intelId = await this.syncFindingToIntel(finding);
            await this.db.query('UPDATE burp_findings SET synced_to_intel = true, intel_id = $1 WHERE id = $2', [intelId, finding.id]);
            syncedCount++;
          }
        }
        res.json({ success: true, count: syncedCount });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/scope/:connectionId', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM burp_scope WHERE connection_id = $1 AND session_id = $2',
          [req.params.connectionId, req.activeSessionId]
        );
        res.json({ success: true, scope: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/scope/:connectionId', async (req, res) => {
      try {
        const { scope_type, protocol, host, port, file_path } = req.body;
        const result = await this.db.query(
          `INSERT INTO burp_scope (connection_id, scope_type, protocol, host, port, file_path, session_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
          [req.params.connectionId, scope_type, protocol, host, port, file_path, req.activeSessionId]
        );
        res.json({ success: true, rule: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.delete('/scope/:connectionId/:scopeId', async (req, res) => {
      try {
        await this.db.query('DELETE FROM burp_scope WHERE id = $1 AND connection_id = $2', [req.params.scopeId, req.params.connectionId]);
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/scope/:connectionId/sync-to-burp', async (req, res) => {
      try {
        const conn = await this.getConnection(req.params.connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        const scopeResult = await this.db.query(
          'SELECT * FROM burp_scope WHERE connection_id = $1 AND session_id = $2',
          [req.params.connectionId, req.activeSessionId]
        );
        
        const includeRules = [];
        const excludeRules = [];
        
        for (const rule of scopeResult.rows) {
          const burpRule = {
            enabled: true,
            protocol: rule.protocol || 'any',
            host: rule.host || '',
            port: rule.port ? String(rule.port) : '',
            file: rule.file_path || ''
          };
          
          if (rule.scope_type === 'include') {
            includeRules.push(burpRule);
          } else {
            excludeRules.push(burpRule);
          }
        }
        
        const scopePayload = {
          target: {
            scope: {
              include: includeRules,
              exclude: excludeRules
            }
          }
        };
        
        await this.makeBurpRequest(conn, 'PUT', '/v0.1/scope', scopePayload);
        
        logger.info('Scope synced to Burp', { 
          connectionId: conn.id, 
          includeCount: includeRules.length, 
          excludeCount: excludeRules.length 
        });
        
        res.json({ 
          success: true, 
          message: 'Scope synced to Burp', 
          includeCount: includeRules.length,
          excludeCount: excludeRules.length
        });
      } catch (error) {
        logger.error('Failed to sync scope to Burp', { error: error.message });
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/scope/:connectionId/sync-from-burp', async (req, res) => {
      try {
        const conn = await this.getConnection(req.params.connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        const scopeResponse = await this.makeBurpRequest(conn, 'GET', '/v0.1/scope');
        const rules = scopeResponse.data.target.scope.include || [];
        
        for (const rule of rules) {
          await this.db.query(
            `INSERT INTO burp_scope (connection_id, scope_type, protocol, host, port, file_path, session_id)
             VALUES ($1, 'include', $2, $3, $4, $5, $6)
             ON CONFLICT DO NOTHING`,
            [conn.id, rule.protocol, rule.host, rule.port, rule.file, req.activeSessionId]
          );
        }
        
        res.json({ success: true, count: rules.length });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/inject/detect', async (req, res) => {
      try {
        const { responseBody, url } = req.body;
        const points = [];
        
        if (url && url.includes('?')) {
          const queryParams = new URL(url, 'http://dummy.com').searchParams;
          for (const [key, value] of queryParams) {
             points.push({ type: 'reflected_param', location: 'url', parameter: key, evidence: value, confidence: 'medium' });
          }
        }

        if (responseBody) {
          if (responseBody.includes('<form')) points.push({ type: 'html_form', location: 'body', confidence: 'high' });
          if (responseBody.includes('<input')) points.push({ type: 'input_field', location: 'body', confidence: 'medium' });
          if (responseBody.includes('type="hidden"')) points.push({ type: 'hidden_field', location: 'body', confidence: 'low' });
          
          const errorPatterns = [
            { pattern: 'SQL syntax', type: 'sql_error_mysql' },
            { pattern: 'ORA-', type: 'sql_error_oracle' },
            { pattern: 'PostgreSQL query', type: 'sql_error_postgres' },
            { pattern: 'Microsoft OLE DB', type: 'sql_error_mssql' },
            { pattern: 'syntax error', type: 'generic_error' }
          ];

          for (const { pattern, type } of errorPatterns) {
            if (responseBody.includes(pattern)) {
              points.push({ type, location: 'response', evidence: pattern, confidence: 'high' });
            }
          }

          const sinks = ['eval(', 'innerHTML', 'document.write', 'setTimeout(', 'setInterval('];
          for (const sink of sinks) {
            if (responseBody.includes(sink)) {
              points.push({ type: 'js_sink', location: 'response', parameter: sink, confidence: 'medium' });
            }
          }
        }
        
        res.json({ success: true, points });
      } catch (error) {
        res.status(500).json({ success: false, error: error.message });
      }
    });

    this.router.post('/inject/route-payloads', async (req, res) => {
      try {
        const { injectionType } = req.body;
        const category = this._mapInjectionTypeToArsenalCategory(injectionType);
        
        const result = await this.db.query(
          "SELECT * FROM arsenal_items WHERE category_id IN (SELECT id FROM arsenal_categories WHERE name LIKE $1) LIMIT 500",
          [category]
        );
        
        const payloads = result.rows.map(row => row.content).filter(Boolean);
        res.json({ success: true, payloadCount: payloads.length, payloads });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/inject/smart-fuzz', async (req, res) => {
      try {
        const { responseHeaders } = req.body;
        const stack = this._detectTechStack(responseHeaders);
        
        let payloads = [];
        for (const tech of stack) {
          const result = await this.db.query(
            "SELECT * FROM arsenal_items WHERE tags @> $1::text[] LIMIT 100",
            [[tech.toLowerCase()]]
          );
          payloads = [...payloads, ...result.rows.map(r => r.content)];
        }
        
        res.json({ success: true, detectedStack: stack, payloadCount: payloads.length, payloads });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/inject/send-to-repeater', async (req, res) => {
      try {
        const { connectionId, request } = req.body;
        const conn = await this.getConnection(connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        await this.makeBurpRequest(conn, 'POST', '/v0.1/repeater', { request });
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/inject/send-to-intruder', async (req, res) => {
      try {
        const { connectionId, request, payloadPositions } = req.body;
        const conn = await this.getConnection(connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        await this.makeBurpRequest(conn, 'POST', '/v0.1/intruder', { request, payload_positions: payloadPositions });
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/inject/auto-chain', async (req, res) => {
      try {
        const { findingId } = req.body;
        const result = await this.db.query(
          'SELECT * FROM burp_findings WHERE id = $1 AND session_id = $2',
          [findingId, req.activeSessionId]
        );
        if (result.rows.length === 0) return res.status(404).json({ error: 'Finding not found' });
        
        const finding = result.rows[0];
        let type = 'unknown';
        if (finding.name.toLowerCase().includes('sql')) type = 'sqli';
        else if (finding.name.toLowerCase().includes('cross-site scripting')) type = 'xss';
        else if (finding.name.toLowerCase().includes('traversal')) type = 'lfi';
        else if (finding.name.toLowerCase().includes('request forgery')) type = 'ssrf';
        
        const chain = this._generateEscalationChain(type);
        res.json({ success: true, chain });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/inject/correlate', async (req, res) => {
      try {
        const { scanId, connectionId } = req.body;
        const conn = await this.getConnection(connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });

        const scanResult = await this.db.query(
          'SELECT * FROM burp_scans WHERE id = $1 AND session_id = $2',
          [scanId, req.activeSessionId]
        );
        if (scanResult.rows.length === 0) return res.status(404).json({ error: 'Scan not found' });
        
        const taskResponse = await this.makeBurpRequest(conn, 'GET', `/v0.1/scan/${scanResult.rows[0].burp_task_id}`);
        const issues = taskResponse.data.issue_events || [];
        
        let confirmedCount = 0;
        for (const issue of issues) {
           if (issue.issue.confidence === 'Certain' || issue.issue.severity === 'High') {
             await this.db.query(
               "UPDATE burp_findings SET confidence = 'Certain' WHERE scan_id = $1 AND name = $2",
               [scanId, issue.issue.name]
             );
             confirmedCount++;
           }
        }
        
        res.json({ success: true, confirmedCount });
      } catch (error) {
         res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/oob/sessions', async (req, res) => {
      try {
        await this.ensureInteractshRegistered();
        const correlationId = this.interactshClient.correlationId;
        const secretKey = this.interactshClient.secretKey;
        
        const result = await this.db.query(
          `INSERT INTO interactsh_sessions (server_url, correlation_id, secret_key, session_id)
           VALUES ($1, $2, $3, $4) RETURNING *`,
          [this.interactshClient.serverUrl, correlationId, secretKey, req.activeSessionId]
        );
        res.json({ success: true, session: result.rows[0] });
      } catch (error) {
        logger.error('OOB session creation failed', { error: error.message });
        const isInteractshError = error.message && (
          error.message.includes('Registration failed') ||
          error.message.includes('ECONNREFUSED') ||
          error.message.includes('ENOTFOUND') ||
          error.message.includes('request error')
        );
        if (isInteractshError) {
          return res.status(502).json({
            success: false,
            error: `Interactsh server unreachable (${this.interactshClient.serverUrl}). Check server URL or network connectivity.`
          });
        }
        res.status(500).json({ success: false, error: 'OOB session creation failed' });
      }
    });

    this.router.get('/oob/sessions', async (req, res) => {
       try {
        const result = await this.db.query(
          'SELECT * FROM interactsh_sessions WHERE session_id = $1 ORDER BY created_at DESC',
          [req.activeSessionId]
        );
        res.json({
          success: true,
          sessions: result.rows,
          registered: this.interactshClient ? this.interactshClient.registered : false,
          server: this.interactshClient ? this.interactshClient.serverUrl : null
        });
       } catch (error) {
          logger.error('OOB sessions list failed', { error: error.message });
          res.status(500).json({ success: false, error: 'Failed to list OOB sessions' });
       }
    });

    this.router.get('/oob/sessions/:id', async (req, res) => {
       try {
        const result = await this.db.query(
          'SELECT * FROM interactsh_sessions WHERE id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        if (result.rows.length === 0) return res.status(404).json({ success: false, error: 'Session not found' });
        
        const interactions = await this.db.query(
          'SELECT * FROM interactsh_interactions WHERE interactsh_session_id = $1 ORDER BY timestamp DESC',
          [req.params.id]
        );
        
        res.json({ success: true, session: result.rows[0], interactions: interactions.rows });
       } catch (error) {
         logger.error('OOB session detail failed', { error: error.message });
         res.status(500).json({ success: false, error: 'Internal server error' });
       }
    });

    this.router.post('/oob/sessions/:id/poll', async (req, res) => {
       try {
        const result = await this.db.query(
          'SELECT * FROM interactsh_sessions WHERE id = $1 AND session_id = $2',
          [req.params.id, req.activeSessionId]
        );
        if (result.rows.length === 0) return res.status(404).json({ success: false, error: 'Session not found' });

        if (!this.interactshClient.registered) {
          return res.json({ success: true, count: 0, warning: 'Interactsh client not registered. Create a new OOB session to connect.' });
        }
        
        const interactions = await this.interactshClient.poll();
        if (interactions && interactions.length > 0) {
           for (const interaction of interactions) {
             await this.handleInteractshInteraction(interaction);
           }
        }
        
        res.json({ success: true, count: interactions ? interactions.length : 0 });
       } catch (error) {
         logger.error('OOB poll failed', { error: error.message });
         res.status(500).json({ success: false, error: 'Internal server error' });
       }
    });

    this.router.delete('/oob/sessions/:id', async (req, res) => {
       try {
        if (this.interactshClient.registered) {
          await this.interactshClient.deregister();
        }
        await this.db.query('DELETE FROM interactsh_sessions WHERE id = $1 AND session_id = $2', [req.params.id, req.activeSessionId]);
        res.json({ success: true });
       } catch (error) {
         logger.error('OOB session delete failed', { error: error.message });
         res.status(500).json({ success: false, error: 'Internal server error' });
       }
    });

    this.router.get('/oob/payloads', async (req, res) => {
       try {
         if (!this.interactshClient.registered) {
           return res.json({
             success: true,
             payloads: {},
             warning: 'Interactsh client not registered. Create an OOB session first to generate payloads.'
           });
         }
         const protocols = ['http', 'dns', 'smtp', 'ldap'];
         const payloads = {};
         for (const proto of protocols) {
           payloads[proto] = this.interactshClient.generatePayload(proto);
         }
         res.json({ success: true, payloads });
       } catch (error) {
         logger.error('OOB payload generation failed', { error: error.message });
         res.status(500).json({ success: false, error: 'Internal server error' });
       }
    });

    this.router.post('/workflow/firstblood-pipeline', async (req, res) => {
      try {
        const { connectionId, targetUrls } = req.body;
        const conn = await this.getConnection(connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        for (const urlStr of targetUrls) {
          try {
            const u = new URL(urlStr);
            await this.db.query(
              `INSERT INTO burp_scope (connection_id, scope_type, protocol, host, port, file_path, session_id)
               VALUES ($1, 'include', $2, $3, $4, $5, $6)
               ON CONFLICT DO NOTHING`,
              [conn.id, u.protocol.replace(':', ''), u.hostname, u.port || (u.protocol === 'https:' ? 443 : 80), u.pathname, req.activeSessionId]
            );
          } catch (urlErr) { logger.debug('Invalid target URL skipped', { url: urlStr, error: urlErr.message }); }
        }

        const burpPayload = { urls: targetUrls };
        const burpResponse = await this.makeBurpRequest(conn, 'POST', '/v0.1/scan', burpPayload);
        const taskId = burpResponse.headers.location || burpResponse.data.task_id; 
        
        const result = await this.db.query(
          `INSERT INTO burp_scans (connection_id, burp_task_id, target_urls, scan_config, session_id, started_at, status)
           VALUES ($1, $2, $3, '{}', $4, NOW(), 'running') RETURNING *`,
          [connectionId, taskId || 'unknown', JSON.stringify(targetUrls), req.activeSessionId]
        );
        
        res.json({ success: true, scanId: result.rows[0].id, message: 'Pipeline started' });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/workflow/auth-scan', async (req, res) => {
      try {
        const { connectionId, targetUrls, authToken, authHeader } = req.body;
        const conn = await this.getConnection(connectionId, req.activeSessionId);
        if (!conn) return res.status(404).json({ error: 'Connection not found' });
        
        const config = {
          scan_configurations: [{ type: 'NamedConfiguration', name: 'Crawl and audit - balanced' }],
          application_logins: [{ password: authToken, type: 'UsernameAndPasswordLogin' }] 
        };
        
        const burpResponse = await this.makeBurpRequest(conn, 'POST', '/v0.1/scan', { urls: targetUrls, ...config });
        const taskId = burpResponse.headers.location || burpResponse.data.task_id;
        
        const result = await this.db.query(
          `INSERT INTO burp_scans (connection_id, burp_task_id, target_urls, scan_config, session_id, started_at, status)
           VALUES ($1, $2, $3, $4, $5, NOW(), 'running') RETURNING *`,
          [connectionId, taskId || 'unknown', JSON.stringify(targetUrls), JSON.stringify(config), req.activeSessionId]
        );
        
        res.json({ success: true, scan: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/workflow/schedule', async (req, res) => {
      try {
        const { connectionId, name, targetUrls, cronExpression, intervalMs } = req.body;
        const result = await this.db.query(
          `INSERT INTO scan_schedules (connection_id, name, target_urls, cron_expression, interval_ms, session_id)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
          [connectionId, name, JSON.stringify(targetUrls), cronExpression, intervalMs, req.activeSessionId]
        );
        res.json({ success: true, schedule: result.rows[0] });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/workflow/schedules', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM scan_schedules WHERE session_id = $1 ORDER BY created_at DESC',
          [req.activeSessionId]
        );
        res.json({ success: true, schedules: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.delete('/workflow/schedules/:id', async (req, res) => {
      try {
        await this.db.query('DELETE FROM scan_schedules WHERE id = $1 AND session_id = $2', [req.params.id, req.activeSessionId]);
        res.json({ success: true });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/workflow/report-merge', async (req, res) => {
      try {
        const { scanIds, includeHogFindings } = req.body;
        
        const burpFindings = await this.db.query(
          'SELECT * FROM burp_findings WHERE scan_id = ANY($1::int[]) AND session_id = $2',
          [scanIds, req.activeSessionId]
        );
        
        let hogFindings = [];
        if (includeHogFindings) {
          const result = await this.db.query(
             'SELECT * FROM vulnerability_intel WHERE session_id = $1 ORDER BY severity DESC',
             [req.activeSessionId]
          );
          hogFindings = result.rows;
        }
        
        res.json({ 
          success: true, 
          report: { 
            burpFindings: burpFindings.rows, 
            hogFindings,
            mergedCount: burpFindings.rows.length + hogFindings.length
          } 
        });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/import/burp-xml', async (req, res) => {
      try {
        const { xmlContent, filename } = req.body;
        if (!xmlContent) return res.status(400).json({ error: 'xmlContent required' });
        
        const parsed = this.xmlParser.parse(xmlContent);
        const issues = parsed.issues?.issue || [];
        const findingsList = Array.isArray(issues) ? issues : [issues];
        
        let imported = 0;
        
        const importRecord = await this.db.query(
          `INSERT INTO scan_imports (source_type, file_name, session_id, import_status) 
           VALUES ('burp-xml', $1, $2, 'processing') RETURNING id`,
          [filename || 'upload.xml', req.activeSessionId]
        );

        for (const issue of findingsList) {
           await this.db.query(
             `INSERT INTO vulnerability_intel 
              (cve_id, host_ip, severity, confidence, source, description, session_id)
              VALUES ($1, $2, $3, $4, 'burp-import', $5, $6)`,
             [
               issue.type || 'BURP-ISSUE', 
               issue.host?.['#text'] || issue.host || 'unknown', 
               issue.severity || 'info', 
               issue.confidence || 'unknown',
               issue.issueDetail || issue.name || 'Imported Issue',
               req.activeSessionId
             ]
           );
           imported++;
        }

        await this.db.query(
          'UPDATE scan_imports SET findings_imported = $1, import_status = $2, completed_at = NOW() WHERE id = $3',
          [imported, 'completed', importRecord.rows[0].id]
        );

        res.json({ success: true, imported });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/import/zap-xml', async (req, res) => {
      try {
        const { xmlContent, filename } = req.body;
        const parsed = this.xmlParser.parse(xmlContent);
        const alerts = parsed.OWASPZAPReport?.site?.alerts?.alertitem || [];
        const findingsList = Array.isArray(alerts) ? alerts : [alerts];
        
        let imported = 0;
        const importRecord = await this.db.query(
          `INSERT INTO scan_imports (source_type, file_name, session_id, import_status) 
           VALUES ('zap-xml', $1, $2, 'processing') RETURNING id`,
          [filename || 'zap.xml', req.activeSessionId]
        );

        for (const f of findingsList) {
           await this.db.query(
             `INSERT INTO vulnerability_intel (cve_id, host_ip, severity, confidence, source, description, remediation, session_id)
              VALUES ($1, $2, $3, $4, 'zap-import', $5, $6, $7)`,
             ['ZAP-' + (f.pluginid || uuidv4().slice(0,8)), 'unknown', f.riskdesc?.split(' ')[0] || 'info', f.confidence || 'unknown', f.desc, f.solution, req.activeSessionId]
           );
           imported++;
        }
        
        await this.db.query('UPDATE scan_imports SET findings_imported = $1, import_status = $2 WHERE id = $3', [imported, 'completed', importRecord.rows[0].id]);
        res.json({ success: true, imported });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/import/zap-json', async (req, res) => {
      try {
        const { jsonContent, filename } = req.body;
        const parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
        const sites = parsed.site || [];
        let imported = 0;
        
        const importRecord = await this.db.query(
          `INSERT INTO scan_imports (source_type, file_name, session_id, import_status) 
           VALUES ('zap-json', $1, $2, 'processing') RETURNING id`,
          [filename || 'zap.json', req.activeSessionId]
        );

        for (const site of sites) {
          const alerts = site.alerts || [];
          for (const f of alerts) {
             await this.db.query(
               `INSERT INTO vulnerability_intel (cve_id, host_ip, severity, confidence, source, description, remediation, session_id)
                VALUES ($1, $2, $3, $4, 'zap-import', $5, $6, $7)`,
               ['ZAP-' + (f.pluginid || uuidv4().slice(0,8)), site['@host'] || 'unknown', f.riskdesc?.split(' ')[0] || 'info', f.confidence || 'unknown', f.desc, f.solution, req.activeSessionId]
             );
             imported++;
          }
        }
        
        await this.db.query('UPDATE scan_imports SET findings_imported = $1, import_status = $2 WHERE id = $3', [imported, 'completed', importRecord.rows[0].id]);
        res.json({ success: true, imported });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/import/sarif', async (req, res) => {
      try {
        const { sarifContent, filename } = req.body;
        const parsed = typeof sarifContent === 'string' ? JSON.parse(sarifContent) : sarifContent;
        let imported = 0;
        
        const importRecord = await this.db.query(
          `INSERT INTO scan_imports (source_type, file_name, session_id, import_status) 
           VALUES ('sarif', $1, $2, 'processing') RETURNING id`,
          [filename || 'scan.sarif', req.activeSessionId]
        );

        for (const run of parsed.runs || []) {
          for (const res of run.results || []) {
             const rule = run.tool?.driver?.rules?.find(r => r.id === res.ruleId);
             await this.db.query(
               `INSERT INTO vulnerability_intel (cve_id, host_ip, severity, source, description, session_id)
                VALUES ($1, 'unknown', $2, 'sarif-import', $3, $4)`,
               [res.ruleId || 'SARIF-ISSUE', res.level || 'warning', res.message?.text || rule?.shortDescription?.text || 'Issue', req.activeSessionId]
             );
             imported++;
          }
        }
        
        await this.db.query('UPDATE scan_imports SET findings_imported = $1, import_status = $2 WHERE id = $3', [imported, 'completed', importRecord.rows[0].id]);
        res.json({ success: true, imported });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/import/caido', async (req, res) => {
      try {
        const { jsonContent, filename } = req.body;
        const parsed = typeof jsonContent === 'string' ? JSON.parse(jsonContent) : jsonContent;
        const findings = Array.isArray(parsed) ? parsed : (parsed.findings || []);
        let imported = 0;

        const importRecord = await this.db.query(
          `INSERT INTO scan_imports (source_type, file_name, session_id, import_status) 
           VALUES ('caido', $1, $2, 'processing') RETURNING id`,
          [filename || 'caido.json', req.activeSessionId]
        );
        
        for (const f of findings) {
           await this.db.query(
             `INSERT INTO vulnerability_intel (cve_id, host_ip, severity, source, description, session_id)
              VALUES ($1, 'unknown', $2, 'caido-import', $3, $4)`,
             ['CAIDO-' + (f.id || uuidv4().slice(0,8)), f.severity || 'info', f.title || 'Caido Finding', req.activeSessionId]
           );
           imported++;
        }
        
        await this.db.query('UPDATE scan_imports SET findings_imported = $1, import_status = $2 WHERE id = $3', [imported, 'completed', importRecord.rows[0].id]);
        res.json({ success: true, imported });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.post('/import/sitemap', async (req, res) => {
      try {
        const { xmlContent, filename } = req.body;
        const parsed = this.xmlParser.parse(xmlContent);
        const items = parsed.items?.item || [];
        const urls = (Array.isArray(items) ? items : [items]).map(i => ({
           url: i.url,
           method: i.method,
           status: i.status,
           length: i.length,
           mimeType: i.mimetype
        }));
        
        res.json({ success: true, urls });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/imports', async (req, res) => {
      try {
        const result = await this.db.query(
          'SELECT * FROM scan_imports WHERE session_id = $1 ORDER BY created_at DESC',
          [req.activeSessionId]
        );
        res.json({ success: true, imports: result.rows });
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });

    this.router.get('/export/findings', async (req, res) => {
      try {
        const { format } = req.query;
        const result = await this.db.query(
          'SELECT * FROM burp_findings WHERE session_id = $1 ORDER BY created_at DESC',
          [req.activeSessionId]
        );
        const findings = result.rows;

        if (format === 'csv') {
           const headers = ['id', 'name', 'severity', 'confidence', 'url', 'description'];
           const csv = [
             headers.join(','),
             ...findings.map(f => headers.map(h => JSON.stringify(f[h] || '')).join(','))
           ].join('\n');
           res.header('Content-Type', 'text/csv');
           return res.send(csv);
        } else if (format === 'sarif') {
           const sarif = {
             version: '2.1.0',
             runs: [{
               tool: { driver: { name: 'HOG Burp Integration' } },
               results: findings.map(f => ({
                 ruleId: f.name,
                 level: f.severity === 'High' ? 'error' : 'warning',
                 message: { text: f.description || f.name },
                 locations: [{ physicalLocation: { artifactLocation: { uri: f.url } } }]
               }))
             }]
           };
           res.json(sarif);
        } else {
           res.json({ findings });
        }
      } catch (error) {
        res.status(500).json({ success: false, error: 'Internal server error' });
      }
    });
  }

  async getConnection(id, sessionId) {
    const result = await this.db.query('SELECT * FROM burp_connections WHERE id = $1 AND session_id = $2', [id, sessionId]);
    return result.rows[0];
  }

  async syncFindingToIntel(finding) {
    const result = await this.db.query(
      `INSERT INTO vulnerability_intel
       (cve_id, host_ip, service_product, severity, confidence, source, description, remediation, evidence, session_id)
       VALUES ($1, $2, 'burp-suite', $3, $4, 'burpsuite', $5, $6, $7, $8)
       RETURNING id`,
      [
        finding.cve_id || `BURP-${finding.burp_serial || uuidv4().slice(0,8)}`,
        finding.url ? new URL(finding.url).hostname : 'unknown',
        finding.severity,
        finding.confidence,
        finding.description,
        finding.remediation,
        finding.evidence,
        finding.session_id
      ]
    );
    return result.rows[0].id;
  }

async makeBurpRequest(connection, method, path, data = null) {
    return new Promise((resolve, reject) => {
      try {
        const url = new URL(connection.url + path);
        const isHttps = url.protocol === 'https:';
        const client = isHttps ? require('https') : require('http');
        
        const options = {
          hostname: url.hostname,
          port: url.port || (isHttps ? 443 : 80),
          path: url.pathname + url.search,
          method: method,
          rejectUnauthorized: false,
          agent: isHttps ? new client.Agent({ rejectUnauthorized: false }) : undefined,
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
          }
        };
                if (connection.api_key) {
            options.headers['Authorization'] = connection.api_key;
        }

        const req = client.request(options, (res) => {
          let body = '';
          res.on('data', (chunk) => body += chunk);
          res.on('end', () => {
            if (res.statusCode >= 200 && res.statusCode < 300) {
              try {
                resolve({ data: body ? JSON.parse(body) : null, headers: res.headers });
              } catch(e) {
                resolve({ data: body, headers: res.headers });
              }
            } else {
              reject(new Error(`Burp API Error: ${res.statusCode} ${body}`));
            }
          });
        });

        req.on('error', (e) => reject(e));

        if (data) {
          req.write(JSON.stringify(data));
        }
        req.end();
      } catch (error) {
        reject(error);
      }
    });
  }
  handleAutoSyncChange(connection) {
    this.stopAutoSync(connection.id);
    if (connection.auto_sync) {
      const interval = setInterval(() => this.syncScanStatus(connection), connection.sync_interval_ms || 30000);
      this.activeConnections.set(connection.id.toString(), { interval });
    }
  }

  stopAutoSync(connectionId) {
    const active = this.activeConnections.get(connectionId.toString());
    if (active && active.interval) {
      clearInterval(active.interval);
      this.activeConnections.delete(connectionId.toString());
    }
  }

  async syncScanStatus(connection) {
    try {
      const scans = await this.db.query(
        "SELECT * FROM burp_scans WHERE connection_id = $1 AND status = 'running'",
        [connection.id]
      );
      for (const scan of scans.rows) {
        try {
          const taskResponse = await this.makeBurpRequest(connection, 'GET', `/v0.1/scan/${scan.burp_task_id}`);
          if (taskResponse && taskResponse.data) {
            const progress = taskResponse.data.scan_metrics?.scan_progress_percentage || 0;
            const status = taskResponse.data.scan_status;
            await this.db.query(
              'UPDATE burp_scans SET progress = $1, status = $2 WHERE id = $3',
              [progress, status, scan.id]
            );
            // Ingest findings when scan completes
            if (status === 'succeeded' || status === 'finished') {
              await this.db.query(
                'UPDATE burp_scans SET completed_at = NOW() WHERE id = $1',
                [scan.id]
              );
              const issues = taskResponse.data.issue_events || [];
              for (const issueEvent of issues) {
                const issueData = issueEvent.issue || issueEvent;
                try {
                  await this.db.query(
                    `INSERT INTO burp_findings
                     (scan_id, connection_id, name, description, severity, confidence,
                      host, port, path, url, evidence, burp_serial, session_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
                    [
                      scan.id,
                      connection.id,
                      issueData.name || issueData.issue_type_name || 'Unknown Issue',
                      issueData.issue_background || issueData.description || '',
                      (issueData.severity || 'information').toLowerCase(),
                      (issueData.confidence || 'tentative').toLowerCase(),
                      issueData.origin || issueData.host || connection.url,
                      issueData.port || null,
                      issueData.path || '/',
                      issueData.origin ? `${issueData.origin}${issueData.path || '/'}` : connection.url,
                      JSON.stringify({
                        request: issueData.evidence?.request_response?.request || null,
                        response: issueData.evidence?.request_response?.response || null,
                        detail: issueData.issue_detail || null
                      }),
                      issueData.serial_number?.toString() || issueData.type_index?.toString() || null,
                      scan.session_id
                    ]
                  );
                } catch (insertErr) {
                  logger.warn(`Failed to insert finding from scan ${scan.id}`, { error: insertErr.message });
                }
              }
              logger.info(`Ingested ${issues.length} findings from Burp scan ${scan.burp_task_id}`);
              this.io.to(`session-${scan.session_id}`).emit('burp:findings-synced', {
                scanId: scan.id,
                findingCount: issues.length
              });
            }
          }
        } catch (err) {
          logger.warn(`Failed to sync scan ${scan.id}`, { error: err.message });
        }
      }
    } catch (error) {
      logger.error('Auto sync error', { error: error.message });
    }
  }

  _severityToCvss(severity) {
    const map = { high: 8.0, medium: 5.5, low: 3.0, information: 0.0 };
    return map[(severity || '').toLowerCase()] || 0.0;
  }

  _detectTechStack(headers) {
    const stack = [];
    const h = headers || {};
    if (h['server']) stack.push(h['server']);
    if (h['x-powered-by']) stack.push(h['x-powered-by']);
    if (h['x-aspnet-version']) stack.push('ASP.NET');
    if (h['x-generator']) stack.push(h['x-generator']);
    const combined = JSON.stringify(h).toLowerCase();
    if (combined.includes('php')) stack.push('PHP');
    if (combined.includes('django') || combined.includes('python')) stack.push('Python');
    if (combined.includes('express') || combined.includes('node')) stack.push('Node.js');
    if (combined.includes('ruby') || combined.includes('rails')) stack.push('Ruby');
    if (combined.includes('java') || combined.includes('tomcat') || combined.includes('spring')) stack.push('Java');
    return [...new Set(stack)];
  }

  _mapInjectionTypeToArsenalCategory(type) {
    const mapping = {
      sqli: '%sql%', xss: '%xss%', xxe: '%xxe%', ssti: '%template%',
      cmdi: '%command%', lfi: '%traversal%', ssrf: '%ssrf%', rce: '%rce%',
      idor: '%idor%', upload: '%upload%', deserialization: '%deseriali%'
    };
    return mapping[type] || '%' + type + '%';
  }

  _generateEscalationChain(findingType) {
    const chains = {
      sqli: [
        { step: 1, action: 'Extract database version', technique: 'UNION SELECT @@version' },
        { step: 2, action: 'Enumerate databases', technique: 'UNION SELECT schema_name FROM information_schema.schemata' },
        { step: 3, action: 'Read sensitive files', technique: 'LOAD_FILE or UTL_FILE' },
        { step: 4, action: 'Write webshell', technique: 'INTO OUTFILE or xp_cmdshell' },
        { step: 5, action: 'Execute OS commands', technique: 'xp_cmdshell or sys_exec' }
      ],
      xss: [
        { step: 1, action: 'Steal session cookies', technique: 'document.cookie exfiltration' },
        { step: 2, action: 'Keylog user input', technique: 'addEventListener keypress' },
        { step: 3, action: 'Phish credentials', technique: 'DOM manipulation login form' },
        { step: 4, action: 'Pivot to admin', technique: 'CSRF via stored XSS' }
      ],
      lfi: [
        { step: 1, action: 'Read /etc/passwd', technique: '../../etc/passwd' },
        { step: 2, action: 'Read application source', technique: 'php://filter/convert.base64-encode' },
        { step: 3, action: 'Log poisoning for RCE', technique: 'Inject PHP in User-Agent -> include access.log' },
        { step: 4, action: 'Remote code execution', technique: 'PHP wrapper or log inclusion' }
      ],
      ssrf: [
        { step: 1, action: 'Scan internal network', technique: 'http://127.0.0.1:PORT' },
        { step: 2, action: 'Access cloud metadata', technique: 'http://169.254.169.254' },
        { step: 3, action: 'Read internal services', technique: 'gopher:// or dict://' },
        { step: 4, action: 'Pivot to RCE', technique: 'Internal service exploitation' }
      ]
    };
    return chains[findingType] || [{ step: 1, action: 'Manual investigation required', technique: 'Review finding details' }];
  }

  startScheduler() {
    this.schedulerInterval = setInterval(async () => {
      try {
        const now = new Date();
        const schedules = await this.db.query(
          `SELECT ss.*, bc.url AS burp_url, bc.api_key
           FROM scan_schedules ss
           JOIN burp_connections bc ON ss.connection_id = bc.id
           WHERE ss.enabled = true`
        );
        for (const schedule of schedules.rows) {
          if (this._isDue(schedule, now)) {
            logger.info(`Executing scheduled scan: ${schedule.name || schedule.id}`);
            try {
              const targetUrls = Array.isArray(schedule.target_urls)
                ? schedule.target_urls
                : JSON.parse(schedule.target_urls || '[]');
              const scanConfig = schedule.scan_config || {};
              const scanPayload = {
                urls: targetUrls,
                scan_configurations: scanConfig.scan_configurations || []
              };
              const scanResponse = await this.makeBurpRequest(
                { url: schedule.burp_url, api_key: schedule.api_key },
                'POST',
                '/v0.1/scan',
                scanPayload
              );
              if (scanResponse) {
                const locationHeader = scanResponse.headers && scanResponse.headers.location;
                const taskId = locationHeader
                  ? locationHeader.split('/').pop()
                  : (scanResponse.data && scanResponse.data.task_id) || 'unknown';
                await this.db.query(
                  `INSERT INTO burp_scans (connection_id, burp_task_id, target_urls, scan_config, session_id, started_at, status)
                   VALUES ($1, $2, $3, $4, $5, NOW(), 'running')`,
                  [
                    schedule.connection_id,
                    taskId,
                    JSON.stringify(targetUrls),
                    JSON.stringify(scanConfig),
                    schedule.session_id
                  ]
                );
                await this.db.query(
                  'UPDATE scan_schedules SET last_run_at = NOW(), run_count = COALESCE(run_count, 0) + 1 WHERE id = $1',
                  [schedule.id]
                );
                logger.info(`Scheduled scan launched: task ${taskId} for ${targetUrls[0] || 'unknown'}`);
              }
            } catch (scanErr) {
              logger.error(`Scheduled scan failed: ${schedule.id}`, { error: scanErr.message });
            }
          }
        }
      } catch (error) {
        logger.error('Scheduler tick error', { error: error.message });
      }
    }, 60000);
  }

  _isDue(schedule, now) {
    if (!schedule.last_run_at) return true;
    const lastRun = new Date(schedule.last_run_at);
    const intervalMs = schedule.interval_ms || 3600000;
    return (now.getTime() - lastRun.getTime()) >= intervalMs;
  }

  getRouter() {
    return this.router;
  }
}
module.exports = BurpIntegration;
