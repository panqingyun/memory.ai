import { execFile } from 'node:child_process'
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const inject = ['tools', 'systemPrompt']

const DEFAULTS = {
  // Multi-user HTTP service (accounts + per-user memory store)
  baseUrl: 'https://memory.net.ai/memory',
  summaryCount: 8,
  requestTimeoutMs: 30000,
  // End-to-end encryption key (32 bytes, base64). Never sent to the server.
  encryptionKeyFile: path.join(os.homedir(), '.config', 'ai-memory', 'key.txt'),

  // Legacy SSH transport (deprecated): only used when config.server is set explicitly
  server: 'root@your-server',
  sshKey: path.join(os.homedir(), '.ssh', 'id_ed25519'),
  root: '/opt/memory',
  python: 'python3',
  sshExecutable: process.platform === 'win32' ? 'C:\\Windows\\System32\\OpenSSH\\ssh.exe' : 'ssh',
}

const UNCONFIGURED =
  '记忆库插件还没有登录配置：在插件配置里填写 baseUrl、username、password，或 token，或 tokenFile；' +
  '也可以先用浏览器打开 https://memory.net.ai/memory/ 注册。'

function cfg(config, key) {
  const value = config && config[key]
  return value === undefined || value === '' ? DEFAULTS[key] : value
}

function expandHome(value) {
  if (typeof value !== 'string') return value
  if (value === '~') return os.homedir()
  if (value.startsWith('~/') || value.startsWith('~\\')) return path.join(os.homedir(), value.slice(2))
  return value
}

function modeOf(config) {
  if (config && (config.token || config.tokenFile || (config.username && config.password))) return 'http'
  if (config && config.server) return 'ssh'
  return 'unconfigured'
}

function summarize(items) {
  const lines = []
  for (const item of items) {
    const project = item.projects && item.projects.length ? item.projects.join(', ') : '通用'
    const sources = item.sources && item.sources.length ? item.sources.join('; ') : '（无来源）'
    const score = item.score === undefined || item.score === null ? '' : ' 匹配=' + item.score
    lines.push(`【${item.topic}】 类型=${item.kind} 项目=${project}${score}\n${item.body}\n来源: ${sources}`)
    if (item.superseded_by) lines.push('（已被替代：' + item.superseded_by + '）')
  }
  return lines.join('\n\n')
}

function textBlock(text) {
  return [{ type: 'text', text: String(text) }]
}

function formatSummary(items, n) {
  if (!Array.isArray(items) || items.length === 0) return ''
  const lines = [
    '你有服务器长期记忆库（可用 memory_recall 检索全文、memory_remember 追加）。以下是最近沉淀的长期记忆摘要：',
  ]
  for (const item of items.slice(0, n)) {
    const project = item.projects && item.projects.length ? '[' + item.projects.join('/') + '] ' : ''
    const body = (item.body || '').replace(/\s+/g, ' ').slice(0, 160)
    lines.push(`- ${project}${item.topic}：${body}`)
  }
  lines.push('（记忆可能比你已知的更旧或更全；回答前如不确信，用 memory_recall 检索。）')
  return lines.join('\n')
}

// ------------------------------------------------------------------ end-to-end encryption
const AAD_PREFIX = 'memory-hub:entry:v1:'

function loadLocalKey(config) {
  const inline = config && config.encryptionKey ? String(config.encryptionKey).trim() : ''
  const file = expandHome(String(cfg(config, 'encryptionKeyFile') || ''))
  let raw = inline
  if (!raw) {
    try {
      raw = readFileSync(file, 'utf8').trim()
    } catch {
      raw = ''
    }
  }
  if (!raw) {
    throw new Error(
      '缺少本地加密密钥：请把密钥保存到 ' + (file || '~/.config/ai-memory/key.txt') +
      '（可用 `memory_cli.py keygen` 生成，或从其它设备复制）；密钥只在本机使用，不会上传到服务器。',
    )
  }
  const key = Buffer.from(raw, 'base64')
  if (key.length !== 32) throw new Error('本地加密密钥格式不对：需要 32 字节的 base64（44 个字符）')
  return key
}

function encryptContent(key, entryId, content) {
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(Buffer.from(AAD_PREFIX + entryId, 'utf8'))
  const ct = Buffer.concat([cipher.update(JSON.stringify(content), 'utf8'), cipher.final(), cipher.getAuthTag()])
  return { v: 1, alg: 'AES-256-GCM', nonce: nonce.toString('base64'), ct: ct.toString('base64') }
}

function decryptContent(key, item) {
  if (!item || typeof item !== 'object') throw new Error('服务端返回了无法识别的记录')
  if (!item.enc) return item // legacy plaintext (before migration)
  if (!key) throw new Error('记忆是加密存储的，需要本地加密密钥')
  try {
    const nonce = Buffer.from(item.enc.nonce, 'base64')
    const data = Buffer.from(item.enc.ct, 'base64')
    const tag = data.subarray(data.length - 16)
    const body = data.subarray(0, data.length - 16)
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(Buffer.from(AAD_PREFIX + item.id, 'utf8'))
    decipher.setAuthTag(tag)
    const content = JSON.parse(Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8'))
    const out = { ...item, ...content }
    delete out.enc
    delete out.encrypted
    return out
  } catch {
    throw new Error('解密失败（本地密钥不匹配，或数据损坏）')
  }
}

function normText(text) {
  return String(text == null ? '' : text).normalize('NFKC').toLowerCase()
}

// Local search scoring (the server cannot search ciphertext).
function scoreMemory(query, item) {
  const q = normText(query).trim()
  const title = normText((item.topic || '') + ' ' + (item.tags || []).join(' '))
  const text = normText([title, item.body || '', ...(item.projects || [])].join(' '))
  const parts = q.match(/[a-z0-9_]+|[\u3400-\u9fff]+/g) || []
  if (!parts.length) return 0
  let sum = 0
  for (const part of parts) {
    if (text.includes(part)) {
      sum += 1
      continue
    }
    if (/^[a-z0-9_]+$/.test(part)) {
      const chars = [...new Set(part)]
      const hit = chars.filter((ch) => text.includes(ch)).length
      sum += (hit / Math.max(1, chars.length)) * 0.7
    } else {
      const pairs = new Set()
      for (let i = 0; i < part.length - 1; i++) pairs.add(part.slice(i, i + 2))
      if (!pairs.size) pairs.add(part)
      let hit = 0
      for (const pair of pairs) if (text.includes(pair)) hit++
      sum += (hit / pairs.size) * 0.85
    }
  }
  let score = sum / parts.length
  if (title.includes(q)) score += 0.2
  else if (text.includes(q)) score += 0.1
  return Math.round(score * 10000) / 10000
}

// ------------------------------------------------------------------ HTTP transport
function createHttpAdapter(config) {
  const baseUrl = String(cfg(config, 'baseUrl')).replace(/\/+$/, '')
  const username = config && config.username ? String(config.username) : ''
  const password = config && config.password ? String(config.password) : ''
  let token = config && config.token ? String(config.token) : ''
  const tokenFile = config && config.tokenFile ? expandHome(String(config.tokenFile)) : ''
  let loginPending = null

  function readTokenFile() {
    if (!tokenFile) return ''
    try {
      const raw = readFileSync(tokenFile, 'utf8').trim()
      if (!raw) return ''
      if (raw[0] === '{' || raw[0] === '"') {
        try {
          const data = JSON.parse(raw)
          if (typeof data === 'string') return data
          if (data && typeof data.token === 'string') return data.token
          if (data && data.tokens && typeof data.tokens[baseUrl] === 'string') return data.tokens[baseUrl]
        } catch {
          // fall through and treat the file content as a raw token
        }
      }
      return raw
    } catch {
      return ''
    }
  }

  // Re-read the token file on each request so a fresh `memory_cli.py login` is picked up without a restart.
  function currentToken() {
    if (token) return token
    return readTokenFile()
  }

  async function raw(route, { method = 'GET', body, auth = true } = {}) {
    const headers = {}
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    const bearer = currentToken()
    if (auth && bearer) headers.Authorization = 'Bearer ' + bearer
    let response
    const controller = new AbortController()
    const timeoutMs = Number(cfg(config, 'requestTimeoutMs')) || 30000
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      response = await fetch(baseUrl + route, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      })
    } catch (error) {
      throw new Error('记忆库服务连接失败（' + baseUrl + '）：' + (error && error.message ? error.message : error))
    } finally {
      clearTimeout(timer)
    }
    const text = await response.text()
    let data = null
    try {
      data = text ? JSON.parse(text) : null
    } catch {
      data = null
    }
    return { response, data, text }
  }

  function errorOf(out) {
    const detail = out.data && out.data.error ? out.data.error : (out.text || '').slice(0, 200)
    return detail || 'HTTP ' + out.response.status
  }

  async function login() {
    if (!username || !password) {
      throw new Error(
        '记忆库插件缺少登录配置：请在插件配置里填写 baseUrl、username、password，或 token / tokenFile' +
        '（tokenFile 可用 memory_cli.py login 生成）',
      )
    }
    if (!loginPending) {
      loginPending = raw('/api/login', {
        method: 'POST',
        body: { username, password },
        auth: false,
      })
        .then((out) => {
          if (!out.response.ok) throw new Error('记忆库登录失败：' + errorOf(out))
          token = out.data.token
          return out.data
        })
        .finally(() => {
          loginPending = null
        })
    }
    return loginPending
  }

  async function call(route, body) {
    if (!currentToken()) await login()
    const method = body === undefined ? 'GET' : 'POST'
    let out = await raw(route, { method, body })
    if (out.response.status === 401 && username && password) {
      token = ''
      await login()
      out = await raw(route, { method, body })
    }
    if (!out.response.ok) {
      const hint = out.response.status === 401 && !(username && password)
        ? '（令牌已失效：请重新运行 memory_cli.py login，或在插件配置里填 username/password）'
        : ''
      throw new Error('记忆库服务返回 ' + out.response.status + '：' + errorOf(out) + hint)
    }
    return out.data
  }

  async function fetchAllEntries(history) {
    const all = []
    let offset = 0
    for (;;) {
      const data = await call('/api/entries?limit=500&offset=' + offset + '&history=' + (history ? 1 : 0))
      const batch = Array.isArray(data.items) ? data.items : []
      all.push(...batch)
      offset += batch.length
      if (!batch.length || offset >= (data.total || 0)) break
    }
    return all
  }

  function keyOrNull(hasEncrypted) {
    try {
      return loadLocalKey(config)
    } catch (error) {
      if (hasEncrypted) throw error
      return null
    }
  }

  return {
    mode: 'http',
    async latest(n) {
      const data = await call('/api/latest?n=' + encodeURIComponent(String(n || 8)))
      const items = Array.isArray(data.items) ? data.items : []
      const key = keyOrNull(items.some((item) => item.enc))
      return items.map((item) => decryptContent(key, item))
    },
    async search(args) {
      const rows = await fetchAllEntries(Boolean(args.history))
      const key = keyOrNull(rows.some((item) => item.enc))
      let items = rows.map((item) => decryptContent(key, item))
      if (args.project) {
        const wanted = normText(args.project)
        items = items.filter((item) => (item.projects || []).some((p) => normText(p) === wanted))
      }
      const limit = Math.max(1, Math.min(Number(args.limit) || 8, 100))
      return items
        .map((item) => ({ ...item, score: scoreMemory(args.query, item) }))
        .filter((item) => item.score >= 0.45)
        .sort((a, b) => (b.score - a.score) || ((b.seq || 0) - (a.seq || 0)))
        .slice(0, limit)
    },
    async remember(payload) {
      const key = loadLocalKey(config)
      const id = randomUUID()
      const content = {
        topic: payload.topic,
        body: payload.body,
        kind: payload.kind,
        tags: payload.tags || [],
        projects: payload.projects || [],
        sources: payload.sources || [],
      }
      const body = { id, enc: encryptContent(key, id, content) }
      if (payload.supersedes) body.supersedes = payload.supersedes
      const result = await call('/api/remember', body)
      return { ...result, id: result.id || id }
    },
  }
}

// ------------------------------------------------------------------ legacy SSH transport
function sq(value) {
  return "'" + String(value).replace(/'/g, "'\\''") + "'"
}

function memoryToolArgs(config) {
  return [cfg(config, 'python'), '-X', 'utf8', cfg(config, 'root') + '/tools/memory.py', '--root', cfg(config, 'root')]
}

function runSsh(config, remoteCommand, stdinText, timeoutMs) {
  const args = [
    '-i', cfg(config, 'sshKey'),
    '-o', 'IdentitiesOnly=yes',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', 'ConnectTimeout=20',
    '-o', 'BatchMode=yes',
    cfg(config, 'server'),
    remoteCommand,
  ]
  return new Promise((resolve, reject) => {
    const child = execFile(
      cfg(config, 'sshExecutable'),
      args,
      { maxBuffer: 8 * 1024 * 1024, timeout: timeoutMs, windowsHide: true },
      (error, stdout, stderr) => {
        if (error) {
          const detail = stderr && stderr.trim() ? stderr.trim() : error.message
          reject(new Error('SSH command failed: ' + detail))
          return
        }
        resolve(stdout)
      },
    )
    if (stdinText !== undefined && child.stdin) child.stdin.write(stdinText)
    if (child.stdin) child.stdin.end()
  })
}

function latestProgram(config, n) {
  const root = cfg(config, 'root')
  return `
import sqlite3, json
con = sqlite3.connect('file:${root}/memory.sqlite3?mode=ro', uri=True)
sup = {r[0] for r in con.execute('SELECT supersedes FROM entries WHERE supersedes IS NOT NULL')}
rows = con.execute('SELECT payload FROM entries ORDER BY seq DESC LIMIT 300').fetchall()
out = []
for (payload,) in rows:
    p = json.loads(payload)
    if p.get('id') in sup:
        continue
    out.append({'topic': p.get('topic'), 'kind': p.get('kind'), 'body': p.get('body'), 'projects': p.get('projects', [])})
    if len(out) >= ${Number(n) || 8}:
        break
print(json.dumps(out, ensure_ascii=False))
`
}

function createSshAdapter(config) {
  return {
    mode: 'ssh',
    async latest(n) {
      const remote = [cfg(config, 'python'), '-X', 'utf8', '-'].join(' ')
      const stdout = await runSsh(config, remote, latestProgram(config, n), 30000)
      return JSON.parse(stdout)
    },
    async search(args) {
      const parts = [...memoryToolArgs(config), 'search', sq(args.query), '--json', '--limit', String(args.limit || 8)]
      if (args.project) parts.push('--project', sq(args.project))
      if (args.history) parts.push('--history')
      const stdout = await runSsh(config, parts.join(' '), undefined, 30000)
      let items
      try {
        items = JSON.parse(stdout)
      } catch {
        throw new Error('Memory search returned non-JSON output: ' + stdout.slice(0, 400))
      }
      return Array.isArray(items) ? items : []
    },
    async remember(payload) {
      const parts = [...memoryToolArgs(config), 'append', '--input', '-']
      const stdout = await runSsh(config, parts.join(' '), JSON.stringify(payload), 30000)
      let result
      try {
        result = JSON.parse(stdout)
      } catch {
        throw new Error('Memory append returned non-JSON output: ' + stdout.slice(0, 400))
      }
      return result
    },
  }
}

function createAdapter(config) {
  const mode = modeOf(config)
  if (mode === 'http') return createHttpAdapter(config)
  if (mode === 'ssh') return createSshAdapter(config)
  const unconfigured = () => Promise.reject(new Error(UNCONFIGURED))
  return { mode, latest: unconfigured, search: unconfigured, remember: unconfigured }
}

export function apply(ctx, config = {}) {
  const disposers = []
  const adapter = createAdapter(config)
  let cache = ''
  let refreshing = false

  async function ensureRefresh() {
    if (refreshing) return
    refreshing = true
    try {
      const items = await adapter.latest(cfg(config, 'summaryCount'))
      cache = formatSummary(items, cfg(config, 'summaryCount'))
    } catch {
      // 刷新失败时保留上一次摘要；首次失败则留空，不阻塞其它功能。
    } finally {
      refreshing = false
    }
  }

  disposers.push(ctx.systemPrompt.section({
    name: 'memory:summary',
    order: 400,
    text: () => cache,
  }))

  // 每次新开会话（agent 进入）时刷新一次摘要，不做定时轮询。
  disposers.push(ctx.on('agent/created', () => {
    void ensureRefresh()
  }))

  disposers.push(ctx.tools.register({
    name: 'memory_recall',
    description: 'Search your own server-side long-term memory library and return the most relevant current memories by fuzzy keyword match. Use it to recall settled facts, decisions, preferences and project progress before answering.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        query: { type: 'string', description: 'Keywords to search for (Chinese or English).' },
        limit: { type: 'integer', description: 'Maximum results to return, 1-100. Defaults to 8.' },
        project: { type: 'string', description: 'Optional project name to filter by.' },
        history: { type: 'boolean', description: 'When true, also include superseded (historical) records.' },
      },
      required: ['query'],
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => textBlock(value),
    },
    async execute(args) {
      const items = await adapter.search(args)
      if (items.length === 0) return '没有找到相关记忆。'
      return summarize(items)
    },
  }))

  disposers.push(ctx.tools.register({
    name: 'memory_remember',
    description: 'Append one long-term memory entry to your own server-side memory library. Append-only: it never modifies or deletes existing records.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        topic: { type: 'string', description: 'Short title for this memory.' },
        body: { type: 'string', description: 'The full conclusion, fact or decision to remember.' },
        kind: {
          type: 'string',
          enum: ['fact', 'decision', 'preference', 'progress', 'hypothesis', 'correction'],
          description: 'Memory kind. Use correction only together with supersedes.',
        },
        tags: { type: 'array', items: { type: 'string' }, description: 'Optional tags.' },
        projects: { type: 'array', items: { type: 'string' }, description: 'Optional project names.' },
        sources: { type: 'array', items: { type: 'string' }, description: 'Provenance, at least one recommended, e.g. dsh://session/<id>.' },
        supersedes: { type: 'string', description: 'Optional id of the record this entry corrects; required when kind is correction.' },
      },
      required: ['topic', 'body', 'kind'],
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => textBlock(value),
    },
    async execute(args) {
      const payload = {
        topic: args.topic,
        body: args.body,
        kind: args.kind,
        tags: args.tags || [],
        projects: args.projects || [],
        sources: (args.sources && args.sources.length) ? args.sources : ['dsh://memory/manual'],
      }
      if (args.supersedes) payload.supersedes = args.supersedes
      const result = await adapter.remember(payload)
      const warning = result.warning ? '；警告：' + result.warning : ''
      return '已写入记忆 id=' + result.id + ' hash=' + result.hash + warning
    },
  }))

  return () => {
    for (const dispose of disposers) dispose()
  }
}
