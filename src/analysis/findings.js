// Finding catalog + helper.
//
// A "finding" is a structured fact the parsers/collectors emit — never user-facing
// prose:  { code, severity, category, params, sourceFile }
// The UI/report map (code, params) -> localized text via the i18n dictionaries, and
// level.js derives the 3-level indicator from the severities. This catalog is the
// single source of truth for each finding's severity and category.

import { SEV } from './reference-data.js';

export const CATEGORY = {
  REMOTE_MANAGEMENT: 'remote_management',
  PERMISSIONS: 'sensitive_permissions',
  ACCOUNTS: 'account_associations',
  PAIRING_BACKUP: 'pairing_backup',
  APPS: 'installed_apps',
  UNIFIED_LOG: 'unified_log',
};

// code -> { severity, category }. Adding a finding code means adding it here AND a
// localized template in i18n/finding-codes.json.
export const FINDING_CATALOG = {
  // Remote management
  mdm_enrolled:                 { severity: SEV.HIGH,   category: CATEGORY.REMOTE_MANAGEMENT },
  mdm_vendor_marker:            { severity: SEV.HIGH,   category: CATEGORY.REMOTE_MANAGEMENT },
  config_profile_present:       { severity: SEV.MEDIUM, category: CATEGORY.REMOTE_MANAGEMENT },
  force_encrypted_backup:       { severity: SEV.MEDIUM, category: CATEGORY.REMOTE_MANAGEMENT },
  vpn_profile:                  { severity: SEV.MEDIUM, category: CATEGORY.REMOTE_MANAGEMENT },
  mdm_managed_monitoring_app:   { severity: SEV.HIGH,   category: CATEGORY.REMOTE_MANAGEMENT },

  // Apps (installed / running / backup inventory)
  monitoring_app_present:       { severity: SEV.HIGH,   category: CATEGORY.APPS },

  // Sensitive permissions
  monitoring_app_permission:    { severity: SEV.HIGH,   category: CATEGORY.PERMISSIONS },
  thirdparty_background_location:{ severity: SEV.MEDIUM, category: CATEGORY.PERMISSIONS },

  // Pairing & backup
  paired_computer:              { severity: SEV.INFO,   category: CATEGORY.PAIRING_BACKUP },
  paired_computers_multiple:    { severity: SEV.MEDIUM, category: CATEGORY.PAIRING_BACKUP },
  imazing_paired:               { severity: SEV.MEDIUM, category: CATEGORY.PAIRING_BACKUP },
  local_backup_performed:       { severity: SEV.MEDIUM, category: CATEGORY.PAIRING_BACKUP },

  // Unified-log timeline (lazy scan)
  unified_log_backup_event:     { severity: SEV.MEDIUM, category: CATEGORY.UNIFIED_LOG },
  unified_log_companion:        { severity: SEV.INFO,   category: CATEGORY.UNIFIED_LOG },
};

// Build a finding from a code (severity/category come from the catalog).
export function finding(code, params = {}, sourceFile = '') {
  const meta = FINDING_CATALOG[code];
  if (!meta) throw new Error(`Unknown finding code: ${code}`);
  return { code, severity: meta.severity, category: meta.category, params, sourceFile };
}

// De-duplicate findings that are identical in code + params (+ sourceFile ignored).
export function dedupeFindings(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const key = f.code + '|' + JSON.stringify(f.params);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}
