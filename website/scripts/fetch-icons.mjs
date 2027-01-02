// 把页面用到的图标从 Nieobie/game-icon-pack 抓下来，写进 components/game-icons-data.ts。
// 用法：node scripts/fetch-icons.mjs [--pack <本地图标包目录>]
// 不带参数时从 GitHub 取 main 分支的 no-padding 变体；有本地副本时传 --pack 或设 GAME_ICON_PACK_DIR。
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const target = path.resolve(root, "components/game-icons-data.ts");
const repo = "Nieobie/game-icon-pack";
const ref = "main";

// 页面里用到哪些就写哪些，改完重跑这个脚本。
const icons = ["controller", "share", "map", "cloud-download", "user-group", "folder"];

const packArgIndex = process.argv.indexOf("--pack");
const packDir = packArgIndex >= 0 ? process.argv[packArgIndex + 1] : process.env.GAME_ICON_PACK_DIR;

function findLocal(name) {
  const base = path.resolve(packDir, "svg", "no-padding");
  for (const category of fs.readdirSync(base)) {
    const candidate = path.join(base, category, `${name}.svg`);
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, "utf8");
    }
  }
  throw new Error(`图标包里没有 ${name}.svg（在 ${base} 下找的）`);
}

async function findRemote(name) {
  const response = await fetch(`https://api.github.com/repos/${repo}/git/trees/${ref}?recursive=1`, {
    headers: { "User-Agent": "radionoise-docs" },
  });
  if (!response.ok) {
    throw new Error(`读取图标包目录失败：${response.status}。可以克隆图标包后用 --pack 指定目录。`);
  }
  const tree = await response.json();
  const match = tree.tree.find((entry) =>
    entry.path.startsWith("svg/no-padding/") && entry.path.endsWith(`/${name}.svg`),
  );
  if (!match) {
    throw new Error(`图标包里没有 ${name}.svg`);
  }
  const raw = await fetch(`https://raw.githubusercontent.com/${repo}/${ref}/${match.path}`, {
    headers: { "User-Agent": "radionoise-docs" },
  });
  if (!raw.ok) {
    throw new Error(`下载 ${match.path} 失败：${raw.status}`);
  }
  return raw.text();
}

async function readSvg(name) {
  return packDir ? findLocal(name) : findRemote(name);
}

function parseSvg(name, svg) {
  const viewBox = /viewBox="([^"]+)"/.exec(svg);
  const open = svg.indexOf(">", svg.indexOf("<svg"));
  const close = svg.lastIndexOf("</svg>");
  if (!viewBox || open < 0 || close < 0) {
    throw new Error(`${name}.svg 里没有 viewBox 或 svg 根元素`);
  }
  return {
    name,
    viewBox: viewBox[1],
    body: svg.slice(open + 1, close).trim(),
  };
}

const resolved = [];
for (const name of icons) {
  resolved.push(parseSvg(name, await readSvg(name)));
}

const lines = resolved.map(
  (icon) =>
    `  ${JSON.stringify(icon.name)}: { viewBox: ${JSON.stringify(icon.viewBox)}, body: ${JSON.stringify(icon.body)} },`,
);
const content = `/** 图标来自 Nieobie/game-icon-pack（CC0-1.0），只内联页面用到的几个。由 scripts/fetch-icons.mjs 生成。 */
export const gameIcons: Record<string, { viewBox: string; body: string }> = {
${lines.join("\n")}
};
`;
fs.writeFileSync(target, content);
console.log(`wrote ${resolved.length} icons -> ${path.relative(root, target)}`);
