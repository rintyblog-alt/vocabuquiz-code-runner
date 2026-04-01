const express = require("express");
const cors = require("cors");
const { execFile, spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3001;
const TIMEOUT_MS = 10000;
const MAX_OUTPUT = 50000; // 50KB max output

app.use(cors());
app.use(express.json({ limit: "1mb" }));

// ── Health check ──
app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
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
  /\beval\s*\(/i,
  /\bexec\s*\(/i,
  /child_process/i,
  /\bimport\s+os\b/,
  /\bimport\s+subprocess\b/,
  /\bimport\s+shutil\b/,
  /\bos\.system\b/,
  /\bos\.popen\b/,
  /\bsubprocess\./,
  /Runtime\.getRuntime\(\)\.exec/,
  /ProcessBuilder/,
  /\bsystem\s*\(/,    // C system()
  /\bpopen\s*\(/,     // C popen()
  /\bfork\s*\(/,      // C fork()
];

function isSafe(code) {
  for (const pat of BLOCKED_PATTERNS) {
    if (pat.test(code)) {
      return { safe: false, reason: `Blocked pattern detected: ${pat.source}` };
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
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

// ── Run a process with timeout + memory limit ──
function runProcess(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let killed = false;

    const proc = spawn(cmd, args, {
      cwd: opts.cwd,
      timeout: TIMEOUT_MS,
      env: { ...process.env, NODE_OPTIONS: "--max-old-space-size=256" },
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
      resolve({ stdout, stderr: err.message, code: 1, timeout: false });
    });

    proc.on("close", (code, signal) => {
      const timeout = signal === "SIGTERM" || killed;
      resolve({
        stdout,
        stderr,
        code: code ?? 1,
        timeout,
      });
    });
  });
}

// ── Language runners ──

async function runPython(code, dir) {
  const file = path.join(dir, "main.py");
  fs.writeFileSync(file, code);
  return runProcess("python3", [file], { cwd: dir });
}

async function runJavaScript(code, dir) {
  const file = path.join(dir, "main.js");
  fs.writeFileSync(file, code);
  return runProcess("node", ["--max-old-space-size=256", file], { cwd: dir });
}

async function runJava(code, dir) {
  // Extract class name from code, default to Main
  const classMatch = code.match(/public\s+class\s+(\w+)/);
  const className = classMatch ? classMatch[1] : "Main";

  if (!classMatch) {
    code = `public class Main {\n${code}\n}`;
  }

  const file = path.join(dir, `${className}.java`);
  fs.writeFileSync(file, code);

  // Compile
  const compile = await runProcess("javac", [file], { cwd: dir });
  if (compile.code !== 0) {
    return { stdout: "", stderr: compile.stderr, code: compile.code, stage: "compile" };
  }

  // Run
  const result = await runProcess("java", ["-Xmx256m", "-cp", dir, className], { cwd: dir });
  return result;
}

async function runC(code, dir) {
  const srcFile = path.join(dir, "main.c");
  const outFile = path.join(dir, "main");
  fs.writeFileSync(srcFile, code);

  // Compile
  const compile = await runProcess("gcc", [srcFile, "-o", outFile, "-lm"], { cwd: dir });
  if (compile.code !== 0) {
    return { stdout: "", stderr: compile.stderr, code: compile.code, stage: "compile" };
  }

  // Run
  const result = await runProcess(outFile, [], { cwd: dir });
  return result;
}

function runHTML(code) {
  return { stdout: code, stderr: "", code: 0, html: true };
}

// ── POST /run ──
app.post("/run", async (req, res) => {
  const { language, code } = req.body;

  if (!language || !code) {
    return res.status(400).json({ error: "language and code are required" });
  }

  if (typeof code !== "string" || code.length > 100000) {
    return res.status(400).json({ error: "Code too long (max 100KB)" });
  }

  // HTML — just return as-is
  if (language === "html") {
    return res.json({ output: code, html: true, error: null, timeout: false });
  }

  // Security check
  const check = isSafe(code);
  if (!check.safe) {
    return res.status(403).json({ error: check.reason });
  }

  const dir = makeTempDir();

  try {
    let result;

    switch (language) {
      case "python":
        result = await runPython(code, dir);
        break;
      case "javascript":
        result = await runJavaScript(code, dir);
        break;
      case "java":
        result = await runJava(code, dir);
        break;
      case "c":
        result = await runC(code, dir);
        break;
      default:
        return res.status(400).json({ error: `Unsupported language: ${language}` });
    }

    res.json({
      output: result.stdout,
      error: result.stderr || null,
      exitCode: result.code,
      timeout: result.timeout || false,
      stage: result.stage || "run",
    });
  } catch (err) {
    res.status(500).json({ error: "Internal server error: " + err.message });
  } finally {
    cleanup(dir);
  }
});

app.listen(PORT, () => {
  console.log(`Code runner listening on port ${PORT}`);
});
