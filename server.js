const http = require('http')
const fs = require('fs')
const path = require('path')

// SECURITY: the document root every served path must stay inside.
const ROOT = path.resolve('.')

/**
 * Resolves a request URL to an absolute filesystem path confined to ROOT.
 *
 * SECURITY: the previous implementation used `'.' + request.url` directly. Node
 * does not normalize request.url, so a non-browser client (curl, raw socket)
 * sending `GET /../../../../etc/passwd` — or percent-encoded and backslash
 * variants on Windows — read any file readable by the server process, including
 * the developer's wallet files and SSH keys. The listener is unauthenticated.
 *
 * The URL is parsed so the query string and fragment are discarded, the path is
 * percent-decoded before resolution (decoding after the containment check would
 * let `%2e%2e%2f` slip through), and the final absolute path is verified to sit
 * under ROOT.
 *
 * @param {string} requestUrl Raw request target from the HTTP request line.
 * @returns {string|null} Absolute path inside ROOT, or null if it escapes or is malformed.
 */
function resolveWithinRoot (requestUrl) {
  let pathname
  try {
    // The base is a placeholder: only the path component of requestUrl is used.
    pathname = decodeURIComponent(new URL(requestUrl, 'http://localhost').pathname)
  } catch (err) {
    // Malformed percent-encoding — reject rather than guess at the intent.
    return null
  }

  // Reject NUL bytes, which can truncate the path inside native filesystem calls.
  if (pathname.indexOf('\0') !== -1) {
    return null
  }

  const relative = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '')
  const resolved = path.resolve(ROOT, relative)

  // Containment check: the resolved path must be ROOT itself or sit beneath it.
  if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
    return null
  }
  return resolved
}

http.createServer(function (request, response) {
  console.log('request ', request.url)

  const filePath = resolveWithinRoot(request.url)
  if (filePath === null) {
    response.writeHead(403, { 'Content-Type': 'text/plain' })
    response.end('Forbidden\n', 'utf-8')
    return
  }

  const extname = String(path.extname(filePath)).toLowerCase()
  const mimeTypes = {
    '.html': 'text/html',
    '.js': 'text/javascript',
    '.css': 'text/css',
    '.json': 'application/json',
    '.png': 'image/png',
    '.jpg': 'image/jpg',
    '.gif': 'image/gif',
    '.svg': 'image/svg+xml',
    '.wav': 'audio/wav',
    '.mp4': 'video/mp4',
    '.woff': 'application/font-woff',
    '.ttf': 'application/font-ttf',
    '.eot': 'application/vnd.ms-fontobject',
    '.otf': 'application/font-otf',
    '.wasm': 'application/wasm'
  }

  const contentType = mimeTypes[extname] || 'application/octet-stream'

  fs.readFile(filePath, function (error, content) {
    if (error) {
      if (error.code == 'ENOENT') {
        fs.readFile(path.join(ROOT, '404.html'), function (error, content) {
          response.writeHead(404, { 'Content-Type': 'text/html' })
          response.end(content, 'utf-8')
        })
      } else {
        // Return only the error code, never the resolved path, so filesystem
        // layout is not disclosed to the client.
        response.writeHead(500)
        response.end('Sorry, check with the site admin for error: ' + error.code + ' ..\n')
      }
    } else {
      response.writeHead(200, { 'Content-Type': contentType })
      response.end(content, 'utf-8')
    }
  })
// SECURITY: bind to the loopback interface explicitly. Calling listen(port) with
// no host binds every interface, exposing this unauthenticated development file
// server to the whole local network.
}).listen(9110, '127.0.0.1')
console.log('Server running at http://127.0.0.1:9110/')
