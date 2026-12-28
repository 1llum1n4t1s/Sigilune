// Sigilune をビルドし、認証不要の verify と、隔離した status を実行して照合する。
// 使い方: bun --no-env-file .claude/skills/run-sigilune/smoke.mjs
// 安全: login / setup / sign / logout / cert は呼ばない。本人の登録とセッションは読まない。
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const build = spawnSync("cargo", ["build", "--locked"], { cwd: root, stdio: "inherit" });
if (build.status !== 0) process.exit(build.status ?? 1);
const exe = join(root, "target", "debug", "sigilune.exe");

const base = mkdtempSync(join(tmpdir(), "sigilune-smoke-"));
const env = { ...process.env };
for (const k of Object.keys(env)) if (k.toUpperCase().startsWith("SIGILUNE_")) delete env[k];
// 状態フォルダーと資格情報名の両方を、存在しない専用のものにする。
env.SIGILUNE_HOME = join(base, "home");
env.SIGILUNE_CREDENTIAL = `Sigilune-smoke-nonexistent-${process.pid}`;

let failed = 0;
function run(args, code, pattern) {
  const r = spawnSync(exe, args, { env, encoding: "utf8", timeout: 120000 });
  const out = `${r.stdout ?? ""}${r.stderr ?? ""}`;
  const ok = r.status === code && pattern.test(out);
  if (!ok) failed++;
  console.log(`\n${ok ? "OK" : "NG"} sigilune ${args.join(" ")} -> exit ${r.status} (期待 ${code})\n${out.trimEnd()}`);
}

run(["--version"], 0, /^sigilune \d/);
run(["--help"], 0, /verify/);
run(["status"], 0, /Registration: none[\s\S]*Session: none/);

// 署名とタイムスタンプを持つ実行ファイル（実行中の bun）の複製を検証し、1バイト変えると失敗することを見る。
const signed = join(base, "signed.exe");
copyFileSync(process.execPath, signed);
run(["verify", signed], 0, /^OK /);
const bytes = readFileSync(signed);
bytes[bytes.length >> 1] ^= 0xff;
const tampered = join(base, "tampered.exe");
writeFileSync(tampered, bytes);
run(["verify", tampered], 1, /^FAIL /m);
run(["verify", exe], 1, /^FAIL /m);

// 成功したら自分で作った作業フォルダーだけを消し、失敗したら調査用に残す。
if (failed) console.log(`作業フォルダー: ${base}`);
else rmSync(base, { recursive: true });
process.exit(failed ? 1 : 0);
