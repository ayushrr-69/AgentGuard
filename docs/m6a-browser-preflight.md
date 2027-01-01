# M6A browser verification checkpoint

The authorized Playwright 1.66.1 artifacts were downloaded using HTTPS into
a fresh private directory owned by the non-root WSL user. No system packages
or global linker settings were changed. The following table records the initial
download checkpoint.

| Artifact | Bytes | Locally calculated SHA-256 |
| --- | ---: | --- |
| Chromium headless shell 161.0.8219.4, revision 1260 | 138014538 | `5a72bbd73f9031eaca95a604d8e0c2a88286bf35109f2036928ca28c0152a430` |
| Playwright FFmpeg revision 1013 | 2302701 | `ee986434d158f74fb5d9c5ff1092026ceedb63f324fe90b5be89460926b7b679` |

These hashes identify the downloaded bytes. Independent upstream signatures
or checksums were not established. The owner accepted official HTTPS
provenance for this synthetic test only. ZIP contents were checked for
traversal, symlinks, duplicates and bounded expanded size, and CRCs were
validated before extraction. Chromium had 287 entries and 304187483
uncompressed bytes. FFmpeg had two entries and 5296998 uncompressed bytes.

The Chromium source was
`https://cdn.playwright.dev/builds/cft/161.0.8219.4/linux64/chrome-headless-shell-linux64.zip`
and redirected to
`https://storage.googleapis.com/chrome-for-testing-public/161.0.8219.4/linux64/chrome-headless-shell-linux64.zip`.
The FFmpeg source was
`https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1013/ffmpeg-linux.zip`
and redirected to
`https://playwright.download.prss.microsoft.com/dbazure/download/playwright/builds/ffmpeg/1013/ffmpeg-linux.zip`.

## Native dependency blocker

The extracted Chromium executable reports missing `libnspr4.so`,
`libnss3.so`, `libnssutil3.so` and `libasound.so.2` in `ldd`.
FFmpeg is statically linked. The Ubuntu 22.04 amd64 local APT cache and a
read-only APT simulation identify the following minimal package set.
Versions and sizes reflect the existing cached indexes and must be checked
against freshly authenticated Ubuntu metadata before any separately approved
download.

| Package | Cached version | Archive bytes | Installed KiB |
| --- | --- | ---: | ---: |
| libnspr4 | 2:4.35-0ubuntu0.22.04.1 | 119208 | 314 |
| libnss3 | 2:3.98-0ubuntu0.22.04.5 | 1345528 | 4007 |
| libasound2 | 1.2.6.1-1ubuntu1.4 | 390568 | 1155 |
| libasound2-data | 1.2.6.1-1ubuntu1.4 | 19438 | 218 |

The simulation proposed four new packages, zero upgrades or removals.
The package sources are Ubuntu jammy-updates and jammy-security main.
See the official Ubuntu entries for
[NSPR](https://packages.ubuntu.com/jammy-updates/libnspr4),
[NSS](https://packages.ubuntu.com/jammy-updates/libnss3) and
[ALSA](https://packages.ubuntu.com/jammy-updates/libasound2).

A proposed non-root approach was to obtain the four matching packages after
separate authorization, validate their hashes against authenticated Ubuntu
Release and Packages metadata, then extract them into a new private prefix
with `dpkg-deb -x`. Restrict any library search path to the browser process.
Check all transitive dependencies with `ldd` before launch. ALSA data may
need a process-local configuration path. The authorized verification results
are recorded below.
An ordinary disposable hosted runner with suitable libraries is another
option, subject to separate authorization and a reviewed nonprivileged
workflow. No system installation, sudo or global linker change is proposed.

## Authorized private dependency resolution

The owner subsequently authorized private extraction of the four packages.
The fresh APT metadata was fetched into a private directory using the Ubuntu
archive keyring. The jammy, jammy-updates and jammy-security InRelease
signatures were verified with `gpgv`. APT verified package hashes against
those authenticated indexes. Each downloaded archive was also independently
hashed and inspected before `dpkg-deb -x`. No maintainer scripts ran.

| Package | Version | Architecture | Authenticated SHA-256 |
| --- | --- | --- | --- |
| libnspr4 | 2:4.35-0ubuntu0.22.04.1 | amd64 | `b3c96e4a61675c87f8d9655109346748847d859abc95f20493159d06b5aa30ef` |
| libnss3 | 2:3.98-0ubuntu0.22.04.5 | amd64 | `75f3879ab9969a930b5bf4b9229345d57e2ebe310ad8ce58c9d91393d823b236` |
| libasound2 | 1.2.6.1-1ubuntu1.4 | amd64 | `8301ed750f1e58952be1147fc8b3f86a0d491d28e49136a6dda0a0bde3f993af` |
| libasound2-data | 1.2.6.1-1ubuntu1.4 | all | `d0a85b6668ccdcbc57e1fe7f874e0b5d38c26503749f67c7f0345437ede35be5` |

The package control metadata lists libc6 >= 2.34 for NSPR, libc6 >= 2.34
and the matching ALSA data for ALSA, and libc6 >= 2.34, libnspr4 >= 2:4.34
and libsqlite3-0 >= 3.5.9 for NSS. The data package has no Depends field.

The private prefix is under `/home/ayush/agentguard-m6a-libs-70GPI8/prefix`.
The browser is under `/home/ayush/agentguard-m6a-browser-Q1xiCs`.
Only the test command and its children receive the private library path.
`ldd` resolved all five Chromium ELF files, and the browser reported
161.0.8219.4. FFmpeg is statically linked. Package extraction and metadata
remain available for inspection in the private dependency directory.

For scoped cleanup, first verify the exact paths and ownership with `stat`.
After retaining any required evidence, remove only those two newly created
directories. Do not remove the shared Playwright cache, approved Node runtime
or other build directories.

## Browser execution and visual review

The final run used the pinned Chromium 161.0.8219.4 and the private library
prefix above. The mock Playwright suite passed 9/9, including axe checks of
login and all five views at 1440px and 390px. The real HTTPS integration suite
passed 4/4, including CSRF, role denial, session transitions and screenshot
capture. The integration fixture checked its ledger after shutdown.

The first browser run exposed a missing landmark around the session bar.
The HTTPS test also exposed an ambiguous status locator. Both were corrected.
Visual review exposed horizontal page overflow on mobile. The final layout
keeps wide tables in scrollable containers with a visible hint. The tests
check page width across views and exercise delayed authentication notifications.
Earlier failure logs remain in the private staging directory.

Twelve sanitized screenshots were captured in the ignored workspace directory
`artifacts/m6a-browser-reviewed/`. The audit screenshots show the viewport
to avoid capturing a long ledger page. Screenshots use synthetic fixture data
and are excluded from Git. The axe checks cover the tested pages and viewports
and do not establish complete accessibility conformance.

To repeat the browser checks, use the approved native Node runtime and
private frontend staging directory. Set `LD_LIBRARY_PATH` only on the
individual browser command as shown here.

```bash
export PATH=/home/ayush/agentguard-m6a-node-ViYrtK/runtime/bin:/usr/bin:/bin
export PLAYWRIGHT_BROWSERS_PATH=/home/ayush/agentguard-m6a-browser-Q1xiCs
lib=/home/ayush/agentguard-m6a-libs-70GPI8/prefix/usr/lib/x86_64-linux-gnu:/home/ayush/agentguard-m6a-libs-70GPI8/prefix/lib/x86_64-linux-gnu
cd /home/ayush/agentguard-dashboard-yhLmUn
env LD_LIBRARY_PATH="$lib" node node_modules/@playwright/test/cli.js test -c playwright.config.ts
env LD_LIBRARY_PATH="$lib" AGENTGUARD_REPO=/mnt/c/Users/Asus/OneDrive/Documents/ChatGPT/AgentGuard \
  AGENTGUARD_DASHBOARD_BUILD=/home/ayush/agentguard-build/m6a-backend-debug-93kWq5 \
  node node_modules/@playwright/test/cli.js test -c playwright.integration.config.mjs
```
