// Reference data and constants, ported from the forensic module (Surveillance.py).
//
// The stalkerware *application* list is NOT here — it lives in the separately
// maintained /data/surveillance-apps.json (loaded by app-list.js) so it can be
// updated by a simple PR. This file holds the small, stable lookups that rarely
// change: severity levels, sensitive TCC services, location-auth codes, and the
// payload-type labels.

// Severity model (matches SEV_HIGH/MEDIUM/INFO in the Python module).
export const SEV = { HIGH: 3, MEDIUM: 2, INFO: 1 };

// TCC services of particular interest in a surveillance context
// (key -> short description token used by the UI layer).
export const SENSITIVE_TCC_SERVICES = {
  kTCCServiceMicrophone: 'microphone',
  kTCCServicePhotos: 'photos',
  kTCCServicePhotosAdd: 'photos_add',
  kTCCServiceMotion: 'motion',
  kTCCServiceCamera: 'camera',
  kTCCServiceLocation: 'location',
};

// locationd clients.plist "Authorization" values (tested mapping, see Surveillance.py
// for the source citation). A missing key == "Ask Next Time".
export const LOCATION_AUTH_STATUS = {
  1: 'never_or_off',
  2: 'while_using',
  4: 'always_or_on',
  5: 'allow_once',
};

// Plain-language meaning of common configuration-profile payload types.
export const PAYLOAD_TYPE_LABELS = {
  Configuration: 'Profile container',
  'com.apple.applicationaccess': 'Restrictions',
  'com.apple.applicationaccess.new': 'Restrictions',
  'com.apple.applicationaccess.rules': 'App access rules',
  'com.apple.webcontent-filter': 'Web content filter',
  'com.apple.mobiledevice.passwordpolicy': 'Passcode policy',
  'com.apple.wifi.managed': 'Wi-Fi',
  'com.apple.vpn.managed': 'VPN',
  'com.apple.vpn.managed.applayer': 'Per-app VPN',
  'com.apple.dnsSettings.managed': 'DNS settings',
  'com.apple.dnsProxy.managed': 'DNS proxy',
  'com.apple.proxy.http.global': 'Global HTTP proxy',
  'com.apple.webClip.managed': 'Web clip',
  'com.apple.mdm': 'MDM enrolment',
  'com.apple.email.account': 'Email account',
  'com.apple.MCX': 'Managed preferences',
  'com.apple.cellular': 'Cellular',
  'com.apple.security.pkcs12': 'Certificate (PKCS#12)',
  'com.apple.security.pkcs1': 'Certificate',
  'com.apple.security.pem': 'Certificate (PEM)',
  'com.apple.security.root': 'Certificate (root CA)',
  'com.apple.security.scep': 'SCEP certificate enrolment',
};

export function payloadLabel(type) {
  return PAYLOAD_TYPE_LABELS[type] || type || 'payload';
}
