#!/usr/bin/env node
// Drive both MCP servers with the official TypeScript SDK in both protocol eras.
// The Python test installs @modelcontextprotocol/client from Tools/mcp-sdk into an
// ignored cache and passes its path here. Nothing here imports a server dependency.

import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const [root, sdkRoot, python] = process.argv.slice(2);
if (!root || !sdkRoot || !python) {
  console.error('usage: mcp_sdk_check.mjs <repo-root> <sdk-root> <python>');
  process.exit(1);
}

const packageDir = path.join(sdkRoot, 'node_modules', '@modelcontextprotocol', 'client');
const manifest = JSON.parse(
  await readFile(path.join(packageDir, 'package.json'), 'utf8'),
);
const { Client } = await import(
  pathToFileURL(path.join(packageDir, 'dist', 'index.mjs')).href
);
const { StdioClientTransport } = await import(
  pathToFileURL(path.join(packageDir, 'dist', 'stdio.mjs')).href
);

const payload = {
  format: 'json',
  results: { ok: true, text: 'café', nested: { count: 2 } },
};

const servers = [
  {
    name: 'node',
    command: process.execPath,
    args: [path.join(root, 'server', 'index.js')],
  },
  {
    name: 'python',
    command: python,
    args: [path.join(root, 'server', 'index.py')],
  },
];

const eras = [
  { name: 'legacy', mode: { mode: 'legacy' } },
  { name: 'modern', mode: { mode: { pin: '2026-07-28' } } },
];

const results = [];
const failures = [];

for (const server of servers) {
  for (const era of eras) {
    let client = null;
    let stderr = '';
    let result = null;
    try {
      client = new Client(
        { name: 'cndt-mcp-sdk-test', version: '1.0.0' },
        { versionNegotiation: era.mode },
      );
      const transport = new StdioClientTransport({
        command: server.command,
        args: server.args,
        cwd: root,
        stderr: 'pipe',
      });
      transport.stderr?.on('data', (chunk) => {
        stderr += chunk.toString('utf8');
      });
      await client.connect(transport, { timeout: 15000 });
      const listed = await client.listTools();
      const call = await client.callTool({
        name: 'export_results',
        arguments: payload,
      });
      result = {
        server: server.name,
        era: era.name,
        sdk: manifest.version,
        eraReported: client.getProtocolEra(),
        protocolVersion: client.getNegotiatedProtocolVersion(),
        serverInfo: client.getServerVersion() ?? null,
        capabilities: client.getServerCapabilities() ?? null,
        tools: listed.tools.map((tool) => ({
          name: tool.name,
          annotations: tool.annotations ?? null,
        })),
        call,
      };
    } catch (error) {
      failures.push(
        `${server.name} ${era.name} failed: ${error?.stack || String(error)}`,
      );
    } finally {
      if (client) {
        await client.close().catch(() => {});
      }
    }
    if (result) {
      result.stderr = stderr;
      results.push(result);
    }
  }
}

if (failures.length) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log(JSON.stringify(results));
