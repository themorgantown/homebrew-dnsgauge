# 🍺 Homebrew it Yourself: Distributing DNSgauge

Ever wished you could just share your tool with a simple `brew install`? This guide walking you through how we've packaged **DNSgauge** into a fully functional Homebrew formula.

## What is a Homebrew Tap?

A Homebrew **tap** is simply a GitHub repository that contains custom Homebrew formulae. It allows you to distribute your tools without needing to submit them to the official Homebrew core repository. This is perfect for:
- ⚡ **Rapid Iterations**: Push updates instantly.
- 🛠️ **Custom Utilities**: Share specialized tools like this DNS benchmarker.
- 🚀 **Professional UX**: Users just run `brew install`.

---

## 📦 For Users: Installation

To install **DNSgauge**:

```bash
# 1. Add the tap
brew tap themorgantown/dnsgauge

# 2. Install the tool
brew install dnsgauge
```

Once installed, you can simply run:
```bash
dnsgauge --help
```

---

## Releasing a Tagged Version

Turning this Python tool into a "brewable" package involves two repositories and a bit of Ruby.

### Step 1: Finalize the Release
Ensure your code is ready and the version is bumped in `pyproject.toml`. `src/dnsgauge.py` reads the installed package version automatically, so there is no separate hardcoded CLI version to update.

```bash
# Tag the version
git tag v1.3.0
git push origin v1.3.0
```

### Step 2: Update the Formula
Homebrew needs a stable tarball and a matching SHA256 checksum to verify the download. Only point `Formula/dnsgauge.rb` at a tag that already exists on GitHub.

1. **Calculate the SHA256:**
   You can find this in your GitHub Actions logs after pushing a tag, or do it manually:
   ```bash
   curl -L -o v1.3.0.tar.gz https://github.com/themorgantown/homebrew-dnsgauge/archive/refs/tags/v1.3.0.tar.gz
   shasum -a 256 v1.3.0.tar.gz
   ```

2. **Update `Formula/dnsgauge.rb`:**
   Update the `url` and `sha256` fields with the new values.

### Step 3: Test Locally (The Tap Way)
Modern Homebrew (4.0+) requires formulae to be in a tap to be audited or installed.

```bash
bash scripts/test_homebrew.sh
```

That script packages the current working tree into a local tarball, injects the tarball URL and matching checksum into a temporary tap formula, installs it via `local/test/dnsgauge`, runs `brew test`, runs `brew audit`, and executes `dnsgauge` directly.

### Cleaning Up the Local Test Tap

The local Homebrew test flow uses a temporary tap named `local/test`. If that tap is still installed, Homebrew may report:

`Formulae found in multiple taps`

To remove the temporary test tap and avoid conflicts:

```bash
brew uninstall --force local/test/dnsgauge 2>/dev/null || true
brew untap local/test
```

If you intentionally keep both taps installed, use the fully qualified formula name:

```bash
brew install themorgantown/dnsgauge/dnsgauge
```

Rerunning the local Homebrew test script may recreate `local/test`, which is expected.

---

## Pro-Tips for Maintainers

- **Naming Matters**: Your tap repository must be named `homebrew-dnsgauge`. Homebrew looks for the `homebrew-` prefix automatically.
- **Keep it Clean**: Ensure `dnsgauge.py` is executable and includes a proper shebang (`#!/usr/bin/env python3`).
- **Automation**: We've included a GitHub Action in `.github/workflows/homebrew-helper.yml` that handles the checksum calculation for you every time you publish a release!

---

## 🔄 Updating Dependencies

Managing Python dependencies in Homebrew requires keeping the `resource` blocks in sync with your `pyproject.toml`.

### Automated with Dependabot
We've included a `.github/dependabot.yml` which will alert you when `pip` dependencies are outdated. 

### Syncing with Homebrew
After updating dependencies in `pyproject.toml`, you must refresh the Homebrew formula:

```bash
# Run the helper script
./scripts/update_resources.sh
```

This script will:
1. Sync your formula to a local testing tap.
2. Fetch the latest Shasums for all sub-dependencies from PyPI.
3. Update the `resource` blocks in `Formula/dnsgauge.rb` automatically.

---

### Credits & Inspiration
Inspired by the "Brew It Yourself" guide by Evren Tan. We've taken those principles to make **DNSgauge** a first-class citizen in the Homebrew ecosystem.
