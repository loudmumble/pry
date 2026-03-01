# Proteus

Web testing proxy with intercept, repeat, and analysis

## Architecture

- **Runtime**: Node.js 18+, CommonJS
- **API**: Express REST on port 3004
- **MCP**: stdio-based server via @modelcontextprotocol/sdk
- **Logging**: Winston with createModuleLogger(name) pattern

## Commands

```bash
npm start          # Start Express server
npm run dev        # Start with nodemon
npm run mcp        # Start MCP server (stdio)
npm test           # Run tests
npm run lint       # ESLint
proteus serve       # CLI: start server
proteus mcp         # CLI: start MCP server
```

## Hard Rules

- No Docker — runs directly on host
- No TypeScript — plain JavaScript CommonJS
- Secrets from env only
- GitLab only — no GitHub
