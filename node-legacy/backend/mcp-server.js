'use strict';

const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });

const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ListResourcesRequestSchema,
  ReadResourceRequestSchema,
} = require('@modelcontextprotocol/sdk/types.js');

const { createModuleLogger } = require('./modules/logger');
const log = createModuleLogger('mcp-server');

const ProxyManager = require('./modules/proxy');
const proxy = new ProxyManager();

// Helper: invoke an Express-style handler with mock req/res
function callHandler(handler, { body, params, query } = {}) {
  return new Promise((resolve, reject) => {
    const req = {
      body: body || {},
      params: params || {},
      query: query || {},
      activeSessionId: 'mcp-session',
    };
    const res = {
      json: (data) => resolve(data),
      status: (code) => ({
        json: (data) => resolve({ ...data, _status: code }),
      }),
      setHeader: () => {},
      header: () => {},
      send: (data) => resolve({ _raw: data }),
    };
    try {
      const result = handler.call(proxy, req, res);
      if (result && typeof result.catch === 'function') {
        result.catch(reject);
      }
    } catch (err) {
      reject(err);
    }
  });
}

// Format MCP tool response
function mcpResult(data) {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
  };
}

const server = new Server(
  { name: 'proteus', version: '0.1.0' },
  { capabilities: { tools: {}, resources: {} } }
);

// ── Tool definitions ──────────────────────────────────────────────
const TOOLS = [
  {
    name: 'proxy_start',
    description: 'Start the intercepting proxy',
    inputSchema: {
      type: 'object',
      properties: { port: { type: 'number', description: 'Proxy listen port (default 8888)' } },
    },
  },
  {
    name: 'proxy_stop',
    description: 'Stop the intercepting proxy',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'proxy_status',
    description: 'Get current proxy status (running, port, intercept state, request count)',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'proxy_intercept',
    description: 'Toggle request interception on/off',
    inputSchema: {
      type: 'object',
      properties: { enabled: { type: 'boolean', description: 'Enable or disable intercept' } },
      required: ['enabled'],
    },
  },
  {
    name: 'proxy_history',
    description: 'Get proxy request history',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number', description: 'Max results (default 50)' },
        filter: { type: 'string', description: 'Filter string (unused in DB-less mode)' },
        page: { type: 'number', description: 'Page number (default 1)' },
      },
    },
  },
  {
    name: 'proxy_history_detail',
    description: 'Get full detail for a single request from proxy history',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Request ID' } },
      required: ['id'],
    },
  },
  {
    name: 'proxy_repeat',
    description: 'Repeat a captured request by ID, or send an arbitrary request',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Request ID to repeat (from history)' },
        method: { type: 'string', description: 'HTTP method for arbitrary request' },
        url: { type: 'string', description: 'URL for arbitrary request' },
        headers: { type: 'object', description: 'Headers for arbitrary request' },
        body: { type: 'string', description: 'Body for arbitrary request' },
      },
    },
  },
  {
    name: 'proxy_scope',
    description: 'Set proxy scope patterns (regex list of in-scope hosts/URLs)',
    inputSchema: {
      type: 'object',
      properties: { patterns: { type: 'array', items: { type: 'string' }, description: 'Scope patterns' } },
      required: ['patterns'],
    },
  },
  {
    name: 'proxy_clear_history',
    description: 'Clear all proxy request history',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'proxy_extensions',
    description: 'List available proxy extensions and their status',
    inputSchema: { type: 'object', properties: {} },
  },
];

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: TOOLS,
}));

// ── Tool dispatch ─────────────────────────────────────────────────
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  log.info('Tool called', { name });

  try {
    switch (name) {
      case 'proxy_start': {
        const result = await callHandler(proxy.handleStart, {
          body: { port: args.port || 8888 },
        });
        return mcpResult(result);
      }

      case 'proxy_stop': {
        const result = await callHandler(proxy.handleStop);
        return mcpResult(result);
      }

      case 'proxy_status': {
        const result = await callHandler(proxy.handleStatus);
        return mcpResult(result);
      }

      case 'proxy_intercept': {
        const result = await callHandler(proxy.handleSetIntercept, {
          body: { enabled: !!args.enabled },
        });
        return mcpResult(result);
      }

      case 'proxy_history': {
        const result = await callHandler(proxy.handleGetHistory, {
          query: {
            limit: String(args.limit || 50),
            page: String(args.page || 1),
          },
        });
        return mcpResult(result);
      }

      case 'proxy_history_detail': {
        const result = await callHandler(proxy.handleGetHistoryDetail, {
          params: { id: args.id },
        });
        return mcpResult(result);
      }

      case 'proxy_repeat': {
        if (args.id) {
          // Repeat by history ID
          const result = await callHandler(proxy.handleRepeatRequest, {
            params: { id: args.id },
          });
          return mcpResult(result);
        }
        // Arbitrary request
        const result = await callHandler(proxy.handleRepeatArbitrary, {
          body: {
            method: args.method || 'GET',
            url: args.url,
            headers: args.headers || {},
            body: args.body,
          },
        });
        return mcpResult(result);
      }

      case 'proxy_scope': {
        const result = await callHandler(proxy.handleSetScope, {
          body: { patterns: args.patterns || [] },
        });
        return mcpResult(result);
      }

      case 'proxy_clear_history': {
        const result = await callHandler(proxy.handleClearHistory);
        return mcpResult(result);
      }

      case 'proxy_extensions': {
        const result = await callHandler(proxy.handleGetExtensions);
        return mcpResult(result);
      }

      default:
        throw new Error(`Unknown tool: ${name}`);
    }
  } catch (err) {
    log.error('Tool execution failed', { name, error: err.message });
    return {
      content: [{ type: 'text', text: JSON.stringify({ error: err.message }, null, 2) }],
      isError: true,
    };
  }
});

// ── Resources (none for now) ──────────────────────────────────────
server.setRequestHandler(ListResourcesRequestSchema, async () => ({
  resources: [],
}));

server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
  throw new Error(`Unknown resource: ${request.params.uri}`);
});

// ── Entrypoint ────────────────────────────────────────────────────
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  log.info('Proteus MCP server running on stdio');
}

main().catch((err) => {
  log.error('MCP server failed to start', { error: err.message });
  process.exit(1);
});
