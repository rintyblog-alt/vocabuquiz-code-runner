const express = require("express");
const cors = require("cors");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3001;
const TIMEOUT_MS = 30000; // 30 seconds
const MAX_OUTPUT = 100000; // 100KB max output

app.use(cors());
app.use(express.json({ limit: "1mb" }));

// ── Health check ──
app.get("/health", (_req, res) => {
  res.json({ status: "ok", languages: ["python", "javascript", "java", "c", "go", "ruby", "bash", "html"] });
});

// ── Blocked patterns ──
const BLOCKED_PATTERNS = [
  /\brm\s+(-rf?|--)\s/i,
  /\brm\b.*\//i,
  /\bsudo\b/i,
  /\bcurl\b/i,
  /\bwget\b/i,
  /\bchmod\b/i,
  /\bchown\b/i,
  /\bmkfs\b/i,
  /\bdd\s+if=/i,
  /\bkill\b/i,
  /\bpkill\b/i,
  /\breboot\b/i,
  /\bshutdown\b/i,
  /\bnc\s+-/i,
  /\bnetcat\b/i,
  /child_process/i,
  /\bimport\s+os\b/,
  /\bimport\s+subprocess\b/,
  /\bimport\s+shutil\b/,
  /\bos\.system\b/,
  /\bos\.popen\b/,
  /\bsubprocess\./,
  /Runtime\.getRuntime\(\)\.exec/,
  /ProcessBuilder/,
  /\bsystem\s*\(/,
  /\bpopen\s*\(/,
  /\bfork\s*\(/,
];

// Extra dangerous patterns that get a warning (not blocked)
const DANGEROUS_PATTERNS = [
  /\brm\b/i,
  /\bmkdir\s+-p\s+\//i,
  />\s*\/dev\//i,
  /\bformat\b/i,
  /\bdrop\s+table\b/i,
  /\btruncate\b/i,
];

function checkSafety(code) {
  for (const pat of BLOCKED_PATTERNS) {
    if (pat.test(code)) {
      return { safe: false, blocked: true, reason: `Blocked: ${pat.source}` };
    }
  }
  for (const pat of DANGEROUS_PATTERNS) {
    if (pat.test(code)) {
      return { safe: true, warning: true, reason: "Potentially dangerous command detected" };
    }
  }
  return { safe: true };
}

// ── Create temp dir ──
function makeTempDir() {
  const id = crypto.randomBytes(8).toString("hex");
  const dir = path.join(os.tmpdir(), `coderun-${id}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function cleanup(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
}

// ── Run a process with timeout ──
function runProcess(cmd, args, opts = {}) {
  const startTime = Date.now();
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let killed = false;

    const proc = spawn(cmd, args, {
      cwd: opts.cwd,
      timeout: TIMEOUT_MS,
      env: { ...process.env, NODE_OPTIONS: "--max-old-space-size=256", HOME: opts.cwd || os.tmpdir() },
    });

    proc.stdout.on("data", (d) => {
      stdout += d.toString();
      if (stdout.length > MAX_OUTPUT) {
        stdout = stdout.slice(0, MAX_OUTPUT) + "\n...[output truncated]";
        proc.kill();
        killed = true;
      }
    });

    proc.stderr.on("data", (d) => {
      stderr += d.toString();
      if (stderr.length > MAX_OUTPUT) {
        stderr = stderr.slice(0, MAX_OUTPUT) + "\n...[output truncated]";
      }
    });

    proc.on("error", (err) => {
      resolve({ stdout, stderr: err.message, code: 1, timeout: false, duration: Date.now() - startTime });
    });

    proc.on("close", (code, signal) => {
      const timeout = signal === "SIGTERM" || killed;
      resolve({ stdout, stderr, code: code ?? 1, timeout, duration: Date.now() - startTime });
    });
  });
}

// ── Language runners ──

async function runPython(code, dir) {
  fs.writeFileSync(path.join(dir, "main.py"), code);
  return runProcess("python3", [path.join(dir, "main.py")], { cwd: dir });
}

async function runJavaScript(code, dir) {
  fs.writeFileSync(path.join(dir, "main.js"), code);
  return runProcess("node", ["--max-old-space-size=256", path.join(dir, "main.js")], { cwd: dir });
}

async function runJava(code, dir) {
  const classMatch = code.match(/public\s+class\s+(\w+)/);
  const className = classMatch ? classMatch[1] : "Main";
  if (!classMatch) code = `public class Main {\n${code}\n}`;
  const file = path.join(dir, `${className}.java`);
  fs.writeFileSync(file, code);
  const compile = await runProcess("javac", [file], { cwd: dir });
  if (compile.code !== 0) return { ...compile, stage: "compile" };
  return runProcess("java", ["-Xmx256m", "-cp", dir, className], { cwd: dir });
}

async function runC(code, dir) {
  const src = path.join(dir, "main.c");
  const out = path.join(dir, "main");
  fs.writeFileSync(src, code);
  const compile = await runProcess("gcc", [src, "-o", out, "-lm"], { cwd: dir });
  if (compile.code !== 0) return { ...compile, stage: "compile" };
  return runProcess(out, [], { cwd: dir });
}

async function runGo(code, dir) {
  fs.writeFileSync(path.join(dir, "main.go"), code);
  // Go needs a module — create a minimal go.mod
  fs.writeFileSync(path.join(dir, "go.mod"), "module tmp\ngo 1.21\n");
  return runProcess("go", ["run", path.join(dir, "main.go")], { cwd: dir });
}

async function runRuby(code, dir) {
  fs.writeFileSync(path.join(dir, "main.rb"), code);
  return runProcess("ruby", [path.join(dir, "main.rb")], { cwd: dir });
}

async function runBash(code, dir) {
  fs.writeFileSync(path.join(dir, "script.sh"), code);
  return runProcess("bash", [path.join(dir, "script.sh")], { cwd: dir });
}

// ── Auto-detect language from code content ──
function detectLanguage(code) {
  const trimmed = code.trim();
  if (/^#!\/.*python|^import\s|^from\s.*import|^def\s|^class\s.*:|print\s*\(/m.test(trimmed)) return "python";
  if (/^package\s+main|^import\s*\(|^func\s/m.test(trimmed)) return "go";
  if (/^#!\/.*ruby|^require\s|^puts\s|^def\s.*\n.*end$/m.test(trimmed)) return "ruby";
  if (/^#!\/.*bash|^#!\/.*sh|^\s*(echo|ls|cd|mkdir|cat|grep|awk|sed)\s/m.test(trimmed)) return "bash";
  if (/^#include\s|^int\s+main\s*\(/m.test(trimmed)) return "c";
  if (/public\s+class\s|public\s+static\s+void\s+main/m.test(trimmed)) return "java";
  if (/^<!DOCTYPE|^<html/im.test(trimmed)) return "html";
  // Default to javascript (node)
  return "javascript";
}

// ── POST /run ──
app.post("/run", async (req, res) => {
  let { language, code } = req.body;

  if (!code) return res.status(400).json({ error: "code is required" });
  if (typeof code !== "string" || code.length > 100000) return res.status(400).json({ error: "Code too long (max 100KB)" });

  // Auto-detect language if not specified
  if (!language || language === "auto") language = detectLanguage(code);

  // HTML — return as-is
  if (language === "html") return res.json({ output: code, html: true, error: null, timeout: false, exitCode: 0, language });

  // Security check
  const safety = checkSafety(code);
  if (!safety.safe) return res.status(403).json({ error: safety.reason, blocked: true });

  const dir = makeTempDir();
  try {
    let result;
    switch (language) {
      case "python":     result = await runPython(code, dir); break;
      case "javascript": result = await runJavaScript(code, dir); break;
      case "java":       result = await runJava(code, dir); break;
      case "c":          result = await runC(code, dir); break;
      case "go":         result = await runGo(code, dir); break;
      case "ruby":       result = await runRuby(code, dir); break;
      case "bash":
      case "shell":
      case "sh":         result = await runBash(code, dir); break;
      default:           return res.status(400).json({ error: `Unsupported language: ${language}` });
    }

    // Parse error line number from stderr
    let errorLine = null;
    if (result.stderr) {
      const lineMatch = result.stderr.match(/line\s+(\d+)|:(\d+):/);
      if (lineMatch) errorLine = parseInt(lineMatch[1] || lineMatch[2], 10);
    }

    res.json({
      output: result.stdout,
      error: result.stderr || null,
      exitCode: result.code,
      timeout: result.timeout || false,
      stage: result.stage || "run",
      language,
      duration: result.duration || 0,
      errorLine,
      warning: safety.warning ? safety.reason : null,
    });
  } catch (err) {
    res.status(500).json({ error: "Internal server error: " + err.message });
  } finally {
    cleanup(dir);
  }
});

app.listen(PORT, () => {
  console.log(`Code runner listening on port ${PORT}`);
  console.log(`Supported: python, javascript, java, c, go, ruby, bash, html`);
});
