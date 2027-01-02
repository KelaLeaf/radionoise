// 静态导出后把 llms.mdx 下的 Markdown 复制到页面路径，`/docs/...md` 链接继续可用。
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const out = path.resolve(root, 'out');
const source = path.join(out, 'llms.mdx');

if (!fs.existsSync(source)) {
  console.error('缺少 out/llms.mdx，先运行 next build。');
  process.exit(1);
}

function walk(dir, rel, files) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const next = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory()) walk(full, next, files);
    else files.push(next);
  }
}

const files = [];
walk(source, '', files);

let copied = 0;
for (const file of files) {
  if (!file.endsWith('.md')) continue;
  const target = path.join(out, file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.copyFileSync(path.join(source, file), target);
  copied++;
}

console.log(`exported ${copied} markdown files`);
