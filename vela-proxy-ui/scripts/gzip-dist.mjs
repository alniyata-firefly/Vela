import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

const COMPRESSIBLE = new Set(['.html', '.js', '.css', '.svg', '.json', '.webmanifest', '.md'])
const scriptDir = fileURLToPath(new URL('.', import.meta.url))
const distDir = resolve(scriptDir, '..', 'dist')

function walk(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) out.push(...walk(full))
    else if (st.isFile()) out.push(full)
  }
  return out
}

let rawTotal = 0
let gzTotal = 0
let binTotal = 0
let textCount = 0
let binCount = 0

for (const file of walk(distDir).sort()) {
  if (file.endsWith('.gz')) continue
  const ext = extname(file).toLowerCase()
  const raw = readFileSync(file)
  if (COMPRESSIBLE.has(ext)) {
    const gz = gzipSync(raw, { level: 9 })
    writeFileSync(`${file}.gz`, gz)
    rawTotal += raw.length
    gzTotal += gz.length
    textCount += 1
  } else {
    binTotal += raw.length
    binCount += 1
  }
}

console.log(
  `[gzip-dist] text(${textCount}): ${(rawTotal / 1024).toFixed(1)} KiB -> ${(gzTotal / 1024).toFixed(1)} KiB | binary(${binCount}): ${(binTotal / 1024).toFixed(1)} KiB`,
)
