let MitmProxy; try { MitmProxy = require('http-mitm-proxy'); } catch { MitmProxy = null; }
const path = require('path');
const fs = require('fs');
const { execSync } = require('child_process');
let Client; try { Client = require('pg').Client; } catch { Client = null; }
const crypto = require('crypto');
let WebSocket; try { WebSocket = require('ws'); } catch { WebSocket = null; }
const http2 = require('http2');
const http = require('http');
const https = require('https');
const { createModuleLogger } = require('./logger');
const _logger = createModuleLogger('proxy-process');


// Handle uncaught exceptions to prevent silent crashes
process.on('uncaughtException', (err) => {
    log('ERROR', 'Uncaught exception in proxy process', { error: err.message, stack: err.stack });
    if (process.send) {
        process.send({ type: 'ERROR', message: 'Uncaught exception: ' + err.message });
    }
    // Don't exit immediately - try to clean up
    try {
        if (proxy) {
            proxy.close();
            proxy = null;
        }
        if (dbClient) {
            dbClient.end();
            dbClient = null;
        }
    } catch (e) {
        // Ignore cleanup errors
    }
    process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
    log('ERROR', 'Unhandled promise rejection in proxy process', { reason: String(reason) });
    if (process.send) {
        process.send({ type: 'ERROR', message: 'Unhandled rejection: ' + String(reason) });
    }
});


let proxy = null;
let dbClient = null;
let interceptEnabled = false;
let responseInterceptEnabled = false;
let scopePatterns = [];
let scopeEnforced = false;
let upstreamProxy = null;
const pendingIntercepts = new Map();
const pendingResponseIntercepts = new Map();
const requestTimeouts = new Map();
const responseTimeouts = new Map();
const wsConnections = new Map();
const http2Sessions = new Map();

const log = (level, message, data = {}) => {
  if (process.send) {
    process.send({ type: 'LOG', level, message, data });
  } else {
    const logFn = { ERROR: 'error', WARN: 'warn', INFO: 'info', DEBUG: 'debug' }[level] || 'info';
    _logger[logFn](message, data);
  }
};

function ensureCaCert(caDir) {
  if (!fs.existsSync(caDir)) {
    fs.mkdirSync(caDir, { recursive: true, mode: 0o700 });
  }

  const caKeyPath = path.join(caDir, 'ca.key');
  const caCertPath = path.join(caDir, 'ca.crt');

  if (fs.existsSync(caKeyPath) && fs.existsSync(caCertPath)) {
    return { keyPath: caKeyPath, certPath: caCertPath };
  }

  log('INFO', 'Generating new CA certificate for proxy...');

  // Check if openssl is available
  let opensslAvailable = false;
  try {
    execSync('which openssl', { stdio: 'ignore' });
    opensslAvailable = true;
  } catch {
    log('WARN', 'OpenSSL not found in PATH, attempting to use system certificates or skip CA generation');
  }

  if (!opensslAvailable) {
    // Try alternative locations
    const opensslPaths = ['/usr/bin/openssl', '/usr/local/bin/openssl', '/opt/homebrew/bin/openssl'];
    for (const opath of opensslPaths) {
      try {
        if (fs.existsSync(opath)) {
          opensslAvailable = true;
          break;
        }
      } catch { /* openssl check */ }
    }
  }

  if (!opensslAvailable) {
    const errorMsg = 'OpenSSL is not installed or not in PATH. Cannot generate CA certificate for HTTPS interception. Install openssl package.';
    log('ERROR', errorMsg);
    throw new Error(errorMsg);
  }

  try {
    execSync(`openssl genrsa -out "${caKeyPath}" 2048`, { stdio: 'ignore' });
    execSync(
      `openssl req -new -x509 -days 3650 -key "${caKeyPath}" -out "${caCertPath}" -subj "/CN=HOG Proxy CA/O=HOG Security Framework"`,
      { stdio: 'ignore' }
    );
    fs.chmodSync(caKeyPath, 0o600);
    fs.chmodSync(caCertPath, 0o644);
    log('INFO', 'Successfully generated CA certificate', { keyPath: caKeyPath, certPath: caCertPath });
    return { keyPath: caKeyPath, certPath: caCertPath };
  } catch (err) {
    log('ERROR', 'Failed to generate CA certificate', { error: err.message, stack: err.stack });
    throw err;
  }
}

async function connectDb(config) {
  dbClient = new Client({
    host: config.host,
    port: config.port,
    database: config.database,
    user: config.user,
    password: config.password,
    ssl: config.ssl
  });

  try {
    await dbClient.connect();
    log('INFO', 'Connected to database');
  } catch (err) {
    log('ERROR', 'Database connection failed', { error: err.message });
    process.exit(1);
  }
}

async function logRequestToDb(data) {
  if (!dbClient) return;

  const query = `
    INSERT INTO proxy_history (
      method, protocol, host, port, path, query, url,
      request_headers, request_body, response_status, response_headers, response_body,
      duration_ms, client_ip, is_intercepted, was_modified, session_id
    ) VALUES (
      $1, $2, $3, $4, $5, $6, $7,
      $8, $9, $10, $11, $12,
      $13, $14, $15, $16, $17
    )
  `;

  const protocol = data.protocol || 'http';
  const effectiveProtocol = data.isHttp2 ? (protocol === 'https' ? 'h2' : 'h2c') : protocol;

  const values = [
    data.method,
    effectiveProtocol,
    data.host,
    data.port,
    data.path,
    data.query,
    data.url,
    JSON.stringify(data.request_headers),
    data.request_body,
    data.response_status,
    JSON.stringify(data.response_headers),
    data.response_body,
    data.duration_ms,
    data.client_ip,
    data.is_intercepted || false,
    data.was_modified || false,
    data.session_id || null
  ];

  try {
    await dbClient.query(query, values);
  } catch (err) {
    log('ERROR', 'Failed to log request to DB', { error: err.message });
  }
}

function matchesScope(url) {
  if (!scopeEnforced) return true;
  if (scopePatterns.length === 0) return true;
  return scopePatterns.some(pattern => {
    const regex = new RegExp('^' + pattern.replace(/\./g, '\\.').replace(/\*/g, '.*') + '$');
    return regex.test(url) || url.includes(pattern);
  });
}

process.on('message', async (msg) => {
  switch (msg.type) {
    case 'START':
      upstreamProxy = msg.upstreamProxy || null;
      await startProxy(msg);
      break;
    case 'STOP':
      stopProxy();
      break;
    case 'SET_INTERCEPT':
      interceptEnabled = msg.enabled;
      break;
    case 'SET_RESPONSE_INTERCEPT':
      responseInterceptEnabled = msg.enabled;
      break;
    case 'SET_SCOPE':
      scopePatterns = msg.patterns || [];
      break;
    case 'SET_SCOPE_ENFORCED':
      scopeEnforced = !!msg.enforced;
      break;
    case 'SET_UPSTREAM_PROXY':
      upstreamProxy = msg.proxy || null;
      log('INFO', `Upstream proxy ${upstreamProxy ? 'set to ' + upstreamProxy : 'disabled'}`);
      break;
    case 'FORWARD_REQUEST':
      handleForward(msg.requestId, msg.modifiedData);
      break;
    case 'DROP_REQUEST':
      handleDrop(msg.requestId);
      break;
    case 'FORWARD_RESPONSE':
      handleForwardResponse(msg.requestId, msg.modifiedData);
      break;
    case 'DROP_RESPONSE':
      handleDropResponse(msg.requestId);
      break;
  }
});

async function startProxy(config) {
  if (proxy) return;

  await connectDb(config.dbConfig);
  const port = config.port || 8888;
  const caDir = config.caDir || path.join(__dirname, '../../data/proxy-ca');
  const { keyPath, certPath } = ensureCaCert(caDir);

  proxy = new MitmProxy.Proxy();

  proxy.onError((ctx, err) => {
    log('ERROR', 'Proxy error', { error: err.message, url: ctx.clientToProxyRequest?.url });
  });

  proxy.onRequest((ctx, callback) => {
    const req = ctx.clientToProxyRequest;
    const protocol = ctx.isSSL ? 'https:' : 'http:';
    const host = req.headers.host;
    const url = protocol + '//' + host + req.url;

    ctx.startTime = Date.now();
    ctx.requestId = crypto.randomUUID();
    ctx.requestBodyChunks = [];
    
    const upgradeHeader = req.headers['upgrade'];
    const connectionHeader = req.headers['connection'];
    if (upgradeHeader && upgradeHeader.toLowerCase() === 'h2c' && 
        connectionHeader && connectionHeader.toLowerCase().includes('upgrade')) {
      log('INFO', 'HTTP/2 Cleartext (h2c) upgrade detected', { url });
      ctx.isHttp2Upgrade = true;
    }
    
    if (req.httpVersionMajor === 2 || req.httpVersion === '2.0') {
      log('INFO', 'HTTP/2 request detected', { url, version: req.httpVersion });
      ctx.isHttp2 = true;
    }
    
    // Explicitly handle body for logging and intercept
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
        ctx.requestBody = Buffer.concat(chunks);
        
        if (interceptEnabled && matchesScope(url)) {
            log('INFO', 'Request intercepted', { requestId: ctx.requestId, url });
            
            pendingIntercepts.set(ctx.requestId, { 
                ctx, 
                callback,
                originalData: {
                    method: req.method,
                    url: url,
                    headers: req.headers,
                    body: ctx.requestBody
                }
            });

            const timeoutId = setTimeout(() => {
                log('WARN', 'Intercept timeout, auto-forwarding', { requestId: ctx.requestId });
                handleForward(ctx.requestId);
            }, 30000);
            requestTimeouts.set(ctx.requestId, timeoutId);

            if (process.send) {
                process.send({
                    type: 'INTERCEPT_HIT',
                    requestId: ctx.requestId,
                    data: {
                        method: req.method,
                        url: url,
                        headers: req.headers,
                        body: ctx.requestBody.toString('base64')
                    }
                });
            }
            return; // Pause
        }
        
        callback();
    });
    
    delete req.headers['accept-encoding'];
  });
  
  proxy.onRequestData((ctx, chunk, callback) => {
      // Swallow data because we already consumed it in onRequest via req.on('data')
      return callback(null, null); 
  });
  
  proxy.onRequestEnd((ctx, callback) => {
      // Write the body we captured (and potentially modified)
      if (ctx.proxyToServerRequest && ctx.requestBody) {
          ctx.proxyToServerRequest.write(ctx.requestBody);
      }
      return callback();
  });

  proxy.onResponse((ctx, callback) => {
      ctx.responseBodyChunks = [];
      ctx.onResponseData((ctx, chunk, callback) => {
          ctx.responseBodyChunks.push(chunk);
          return callback(null, null);
      });
      
      ctx.onResponseEnd((ctx, callback) => {
          const res = ctx.serverToProxyResponse;
          const duration = Date.now() - ctx.startTime;
          const fullResponseBody = Buffer.concat(ctx.responseBodyChunks);
          const url = (ctx.isSSL ? 'https://' : 'http://') + ctx.clientToProxyRequest.headers.host + ctx.clientToProxyRequest.url;

          const logData = {
            method: ctx.clientToProxyRequest.method,
            protocol: ctx.isSSL ? 'https' : 'http',
            host: ctx.clientToProxyRequest.headers.host.split(':')[0],
            port: parseInt(ctx.clientToProxyRequest.headers.host.split(':')[1] || (ctx.isSSL ? 443 : 80)),
            path: ctx.clientToProxyRequest.url.split('?')[0],
            query: ctx.clientToProxyRequest.url.split('?')[1] || '',
            url,
            request_headers: ctx.clientToProxyRequest.headers,
            request_body: ctx.requestBody,
            response_status: res.statusCode,
            response_headers: res.headers,
            response_body: fullResponseBody,
            duration_ms: duration,
            client_ip: ctx.clientToProxyRequest.socket.remoteAddress,
            is_intercepted: !!ctx.wasIntercepted,
            was_modified: !!ctx.wasModified,
            session_id: null,
            isHttp2: !!ctx.isHttp2 || !!ctx.isHttp2Upgrade
          };

          logRequestToDb(logData);
          
          if (process.send) {
            process.send({
                type: 'REQUEST_LOG',
                data: {
                    id: ctx.requestId,
                    method: logData.method,
                    url: logData.url,
                    status: logData.response_status,
                    duration: logData.duration_ms
                }
            });
          }

          if (responseInterceptEnabled && matchesScope(url)) {
            log('INFO', 'Response intercepted', { requestId: ctx.requestId, url, status: res.statusCode });
            
            const responseCallback = callback;
            pendingResponseIntercepts.set(ctx.requestId, {
              ctx,
              callback: responseCallback,
              responseBody: fullResponseBody,
              originalData: {
                statusCode: res.statusCode,
                headers: res.headers,
                body: fullResponseBody.toString('base64')
              }
            });

            const timeoutId = setTimeout(() => {
              log('WARN', 'Response intercept timeout, auto-forwarding', { requestId: ctx.requestId });
              handleForwardResponse(ctx.requestId);
            }, 30000);
            responseTimeouts.set(ctx.requestId, timeoutId);

            if (process.send) {
              process.send({
                type: 'RESPONSE_INTERCEPT_HIT',
                requestId: ctx.requestId,
                data: {
                  statusCode: res.statusCode,
                  headers: res.headers,
                  body: fullResponseBody.toString('base64'),
                  url
                }
              });
            }
            return;
          }

          ctx.proxyToClientResponse.write(fullResponseBody);
          return callback();
      });
      return callback();
  });

  proxy.onWebSocketConnection((ctx, callback) => {
    const req = ctx.clientToProxyRequest;
    const wsKey = req.headers['sec-websocket-key'];
    const protocol = ctx.isSSL ? 'wss:' : 'ws:';
    const url = protocol + '//' + req.headers.host + req.url;
    
    log('INFO', 'WebSocket connection detected', { url });
    
    const wsId = crypto.randomUUID();
    ctx.wsId = wsId;
    ctx.startTime = Date.now();
    
    const wsProxy = ctx.proxyToServerWebSocketProxy;
    const client = ctx.clientToProxyWebSocket;
    
    wsConnections.set(wsId, {
      url,
      startTime: ctx.startTime,
      messagesClient: 0,
      messagesServer: 0,
      frames: []
    });
    
    if (client) {
      client.on('message', (data, isBinary) => {
        const wsConn = wsConnections.get(wsId);
        if (wsConn) {
          wsConn.messagesClient++;
          wsConn.frames.push({
            direction: 'client_to_server',
            timestamp: Date.now(),
            data: data.toString('base64'),
            isBinary,
            length: data.length
          });
          
          if (process.send) {
            process.send({
              type: 'WS_MESSAGE',
              wsId,
              direction: 'client_to_server',
              data: data.toString('base64'),
              isBinary
            });
          }
        }
      });
      
      client.on('close', () => {
        const wsConn = wsConnections.get(wsId);
        if (wsConn) {
          logWebSocketToDb(wsId, wsConn);
          wsConnections.delete(wsId);
        }
      });
    }
    
    if (wsProxy) {
      wsProxy.on('message', (data, isBinary) => {
        const wsConn = wsConnections.get(wsId);
        if (wsConn) {
          wsConn.messagesServer++;
          wsConn.frames.push({
            direction: 'server_to_client',
            timestamp: Date.now(),
            data: data.toString('base64'),
            isBinary,
            length: data.length
          });
          
          if (process.send) {
            process.send({
              type: 'WS_MESSAGE',
              wsId,
              direction: 'server_to_client',
              data: data.toString('base64'),
              isBinary
            });
          }
        }
      });
      
      wsProxy.on('close', () => {
        const wsConn = wsConnections.get(wsId);
        if (wsConn) {
          logWebSocketToDb(wsId, wsConn);
          wsConnections.delete(wsId);
        }
      });
    }
    
    return callback();
  });

  proxy.onConnect((req, socket, head, callback) => {
    const targetHost = req.url.split(':')[0];
    const targetPort = parseInt(req.url.split(':')[1]) || 443;
    
    if (upstreamProxy) {
      const proxyUrl = new URL(upstreamProxy);
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      
      const upstreamSocket = require('net').connect({
        host: proxyUrl.hostname,
        port: proxyUrl.port || 8080
      });
      
      upstreamSocket.write(`CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n\r\n`);
      
      upstreamSocket.on('data', (data) => {
        if (data.toString().includes('200')) {
          upstreamSocket.pipe(socket);
          socket.pipe(upstreamSocket);
        }
      });
      
      return;
    }
    
    return callback();
  });

  // Check if port is already in use
  const net = require('net');
  const testServer = net.createServer();
  
  await new Promise((resolve, reject) => {
    testServer.once('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        const errorMsg = `Port ${port} is already in use. Choose a different port or stop the conflicting service.`;
        log('ERROR', errorMsg);
        if (process.send) process.send({ type: 'ERROR', message: errorMsg });
        testServer.close();
        reject(new Error(errorMsg));
      } else {
        reject(err);
      }
    });
    testServer.once('listening', () => {
      testServer.close();
      resolve();
    });
    testServer.listen(port);
  }).catch(err => {
    // Re-throw to stop execution
    throw err;
  });

  proxy.listen({ 
    port: port, 
    sslCaDir: caDir,
    forceSNI: true,
    httpsAgent: upstreamProxy ? { proxy: upstreamProxy } : undefined
  }, (err) => {
    if (err) {
      log('ERROR', 'Failed to start proxy', { error: err.message, code: err.code });
      if (process.send) process.send({ type: 'ERROR', message: err.message, code: err.code });
      return;
    }
    log('INFO', `Proxy started on port ${port}` + (upstreamProxy ? ` with upstream ${upstreamProxy}` : ''));
    if (process.send) process.send({ type: 'STARTED', port: port });
  });
}

async function logWebSocketToDb(wsId, wsData) {
  if (!dbClient) return;
  
  const query = `
    INSERT INTO proxy_websockets (
      ws_id, url, messages_client, messages_server, frames, duration_ms, started_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7)
  `;
  
  const duration = Date.now() - wsData.startTime;
  const values = [
    wsId,
    wsData.url,
    wsData.messagesClient,
    wsData.messagesServer,
    JSON.stringify(wsData.frames.slice(0, 1000)),
    duration,
    new Date(wsData.startTime)
  ];
  
  try {
    await dbClient.query(query, values);
  } catch (err) {
    log('ERROR', 'Failed to log WebSocket to DB', { error: err.message });
  }
}

function stopProxy() {
  if (proxy) {
    proxy.close();
    proxy = null;
  }
  if (dbClient) {
    dbClient.end();
    dbClient = null;
  }
  log('INFO', 'Proxy stopped');
  if (process.send) process.send({ type: 'STOPPED' });
}

function handleForward(requestId, modifiedData) {
  const pending = pendingIntercepts.get(requestId);
  if (!pending) return;

  if (requestTimeouts.has(requestId)) {
    clearTimeout(requestTimeouts.get(requestId));
    requestTimeouts.delete(requestId);
  }

  const { ctx, callback } = pending;
  ctx.wasIntercepted = true;

  if (modifiedData) {
    ctx.wasModified = true;
    const req = ctx.clientToProxyRequest;
    
    if (modifiedData.method) {
        req.method = modifiedData.method;
        if (ctx.proxyToServerRequestOptions) {
            ctx.proxyToServerRequestOptions.method = modifiedData.method;
        }
    }
    if (modifiedData.url) {
        req.url = modifiedData.url;
        if (ctx.proxyToServerRequestOptions) {
            // Check if full URL or path
            try {
                const urlObj = new URL(modifiedData.url);
                ctx.proxyToServerRequestOptions.path = urlObj.pathname + urlObj.search;
                // We don't support changing host easily here without re-routing
            } catch (e) {
                // Assume relative path
                ctx.proxyToServerRequestOptions.path = modifiedData.url;
            }
        }
    }
    if (modifiedData.headers) {
      req.headers = modifiedData.headers;
      if (ctx.proxyToServerRequestOptions) {
          ctx.proxyToServerRequestOptions.headers = modifiedData.headers;
      }
    }
    if (modifiedData.body) {
       ctx.requestBody = Buffer.from(modifiedData.body, 'base64');
       req.headers['content-length'] = ctx.requestBody.length;
       if (ctx.proxyToServerRequestOptions) {
           ctx.proxyToServerRequestOptions.headers['content-length'] = ctx.requestBody.length;
       }
    }
  }

  pendingIntercepts.delete(requestId);
  callback();
}

function handleDrop(requestId) {
  const pending = pendingIntercepts.get(requestId);
  if (!pending) return;

  if (requestTimeouts.has(requestId)) {
    clearTimeout(requestTimeouts.get(requestId));
    requestTimeouts.delete(requestId);
  }

  const { ctx } = pending;
  ctx.proxyToClientResponse.writeHead(403, { 'Content-Type': 'text/plain' });
  ctx.proxyToClientResponse.end('Request dropped by HOG Proxy');
  
  pendingIntercepts.delete(requestId);
}

function handleForwardResponse(requestId, modifiedData) {
  const pending = pendingResponseIntercepts.get(requestId);
  if (!pending) return;

  if (responseTimeouts.has(requestId)) {
    clearTimeout(responseTimeouts.get(requestId));
    responseTimeouts.delete(requestId);
  }

  const { ctx, callback, responseBody } = pending;

  if (modifiedData) {
    ctx.wasModified = true;
    const clientRes = ctx.proxyToClientResponse;
    
    if (modifiedData.statusCode) {
      clientRes.statusCode = modifiedData.statusCode;
    }
    if (modifiedData.headers) {
      for (const [key, value] of Object.entries(modifiedData.headers)) {
        clientRes.setHeader(key, value);
      }
    }
    if (modifiedData.body) {
      const newBody = Buffer.from(modifiedData.body, 'base64');
      clientRes.setHeader('content-length', newBody.length);
      ctx.proxyToClientResponse.write(newBody);
    } else {
      ctx.proxyToClientResponse.write(responseBody);
    }
  } else {
    ctx.proxyToClientResponse.write(responseBody);
  }

  pendingResponseIntercepts.delete(requestId);
  callback();
}

function handleDropResponse(requestId) {
  const pending = pendingResponseIntercepts.get(requestId);
  if (!pending) return;

  if (responseTimeouts.has(requestId)) {
    clearTimeout(responseTimeouts.get(requestId));
    responseTimeouts.delete(requestId);
  }

  const { ctx, callback } = pending;
  ctx.proxyToClientResponse.writeHead(403, { 'Content-Type': 'text/plain' });
  ctx.proxyToClientResponse.end('Response dropped by HOG Proxy');
  
  pendingResponseIntercepts.delete(requestId);
}
