import fs from "fs";
import path from "path";
import crypto from "crypto";
import { execSync } from "child_process";

const root = process.cwd();
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const version = pkg.version;

const args = process.argv.slice(2);
const targetIdx = args.indexOf("--target");
const target = targetIdx !== -1 ? args[targetIdx + 1] : `${process.platform}-${process.arch}`;

const releasesDir = path.join(root, "releases");
const stagingName = `pq-aa-sdk-v${version}-${target}`;
const stagingDir = path.join(releasesDir, stagingName);

fs.rmSync(stagingDir, { recursive: true, force: true });
fs.mkdirSync(stagingDir, { recursive: true });

function copyIfExists(srcRel, destRel) {
  const src = path.join(root, srcRel);
  const dest = path.join(stagingDir, destRel);
  if (fs.existsSync(src)) {
    fs.cpSync(src, dest, { recursive: true });
  }
}

// Copy compiled SDK, contracts, ABIs, and docs
copyIfExists("dist", "dist");
copyIfExists("contracts", "contracts");
copyIfExists("README.md", "README.md");
copyIfExists("package.json", "package.json");
copyIfExists(".env.example", ".env.example");

// Copy only clean ABI/bytecode JSONs (excluding .dbg.json)
const artifactsSrc = path.join(root, "artifacts", "contracts");
const abiDest = path.join(stagingDir, "abis");
if (fs.existsSync(artifactsSrc)) {
  fs.mkdirSync(abiDest, { recursive: true });
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.name.endsWith(".json") && !entry.name.endsWith(".dbg.json")) {
        fs.copyFileSync(full, path.join(abiDest, entry.name));
      }
    }
  };
  walk(artifactsSrc);
}

// Create platform archive
let archiveName;
if (target.startsWith("win32")) {
  archiveName = `${stagingName}.zip`;
  const archivePath = path.join(releasesDir, archiveName);
  fs.rmSync(archivePath, { force: true });
  execSync(
    `powershell -NoProfile -Command "Compress-Archive -Path '${stagingDir}\\*' -DestinationPath '${archivePath}' -Force"`,
    { stdio: "inherit" }
  );
} else {
  archiveName = `${stagingName}.tar.gz`;
  execSync(`tar -czf "${archiveName}" "${stagingName}"`, {
    cwd: releasesDir,
    stdio: "inherit",
  });
}

// Also generate npm tarball (.tgz)
execSync(`npm pack --pack-destination "${releasesDir}"`, { stdio: "inherit" });

// Clean staging folder
fs.rmSync(stagingDir, { recursive: true, force: true });

// Write SHA256SUMS.txt for all archives in releases/
const files = fs
  .readdirSync(releasesDir)
  .filter((f) => f.endsWith(".zip") || f.endsWith(".tar.gz") || f.endsWith(".tgz"));

const sums = files.map((f) => {
  const data = fs.readFileSync(path.join(releasesDir, f));
  const hash = crypto.createHash("sha256").update(data).digest("hex");
  return `${hash}  ${f}`;
});

fs.writeFileSync(path.join(releasesDir, "SHA256SUMS.txt"), sums.join("\n") + "\n");
console.log(`\nPackaged release artifacts in ${releasesDir}:`);
for (const line of sums) console.log(" ", line);
