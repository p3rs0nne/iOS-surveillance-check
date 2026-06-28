// Allow-list for the sysdiagnose pre-filter.
//
// Only files a sysdiagnose collector actually reads are kept; the rest of the
// archive streams past and is discarded. Patterns mirror the sysdiagnose source
// paths in the forensic reference module. `*` matches any characters including
// `/` (fnmatch semantics, as the reference module uses).
//
// Categories:
//   'collect'      → buffer the (small) file in memory for parsing
//   'scan-tracev3' → large unified-log file: stream-scan for signatures, then drop
// Anything unmatched is 'skip'.

const RULES = [
  // --- Remote management / configuration profiles (binary plists) ---
  ['*/MCState/Shared/MDM.plist', 'collect'],
  ['*/MCState/Shared/MDMAppManagement.plist', 'collect'],
  ['*/MCState/Shared/MCSettingsEvents.plist', 'collect'],
  ['*/MCState/Shared/ProfileTruth.plist', 'collect'],
  ['*/MCState/Shared/PayloadDependency.plist', 'collect'],
  ['*/MCState/Shared/*.stub', 'collect'],
  ['*/MCState/User/*.stub', 'collect'],
  ['*/MCState/User/*EffectiveUserSettings.plist', 'collect'],
  ['*/MCState/User/Truth.plist', 'collect'],
  ['*/MCState/User/ProfileTruth.plist', 'collect'],

  // --- Sensitive permissions (TCC) ---
  ['*/Accessibility/TCC.db', 'collect'],
  ['*/Accessibility/TCC.db-wal', 'collect'],
  ['*/Accessibility/TCC.db-shm', 'collect'],

  // --- Pairing & backup traces (text log + plist) ---
  ['*/MobileLockdown/lockdownd.log', 'collect'],
  ['*/MobileLockdown/lockdownd.log.1', 'collect'],
  ['*/MobileBackup/com.apple.MobileBackup.plist', 'collect'],

  // --- Installed / running apps ---
  ['*/MobileInstallation/mobile_installation.log.0', 'collect'],
  ['*/MobileInstallation/mobile_installation.log.1', 'collect'],
  ['*/ps.txt', 'collect'],          // running processes incl. third-party .app names

  // --- Unified logs: large, stream-scanned (lazy), never fully buffered ---
  ['*/system_logs.logarchive/*.tracev3', 'scan-tracev3'],
  ['*/system_logs.logarchive/*/*.tracev3', 'scan-tracev3'],
];

function globToRegExp(glob) {
  let re = '^';
  for (const ch of glob) {
    if (ch === '*') re += '.*';
    else if (ch === '?') re += '.';
    else re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(re + '$');
}

const COMPILED = RULES.map(([pattern, category]) => [globToRegExp(pattern), category]);

// Returns 'collect' | 'scan-tracev3' | 'skip'.
export function classify(name) {
  const base = name.slice(name.lastIndexOf('/') + 1);
  if (base.startsWith('._')) return 'skip'; // macOS AppleDouble sidecar
  for (const [re, category] of COMPILED) if (re.test(name)) return category;
  return 'skip';
}

export function shouldProcess(name) {
  return classify(name) !== 'skip';
}
