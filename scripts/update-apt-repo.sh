#!/usr/bin/env bash
# Rebuild and sign the StreamCrack APT repository from the packages in docs/apt/pool.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
APT_ROOT="${ROOT}/docs/apt"
DIST="${STREAMCRACK_APT_DIST:-stable}"
COMPONENT="${STREAMCRACK_APT_COMPONENT:-main}"
ARCH="${STREAMCRACK_APT_ARCH:-amd64}"
EXPECTED_FINGERPRINT="${STREAMCRACK_GPG_FINGERPRINT:-361DDF0982AD17A93042ED2795595FE84A3EA8A5}"

: "${STREAMCRACK_GPG_PRIVATE_KEY:?STREAMCRACK_GPG_PRIVATE_KEY is required to sign APT metadata}"

if [[ ! "${DIST}" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
  echo "Invalid APT distribution: ${DIST}" >&2
  exit 1
fi
if [[ ! "${COMPONENT}" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
  echo "Invalid APT component: ${COMPONENT}" >&2
  exit 1
fi
if [[ "${ARCH}" != "amd64" ]]; then
  echo "This repository currently publishes only amd64 packages (got ${ARCH})." >&2
  exit 1
fi

for command in gpg gpgv dpkg-scanpackages apt-ftparchive gzip; do
  command -v "${command}" >/dev/null 2>&1 || {
    echo "Required command not found: ${command}" >&2
    exit 1
  }
done

TMP_DIR="$(mktemp -d)"
GNUPGHOME="${TMP_DIR}/gnupg"
RELEASE_STAGE="${TMP_DIR}/release-stage"
PASSPHRASE_FILE="${TMP_DIR}/passphrase"
mkdir -m 0700 -p "${GNUPGHOME}" "${RELEASE_STAGE}"
export GNUPGHOME
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

PRIVATE_KEY_FILE="${TMP_DIR}/streamcrack-private-key"
GPG_IMPORT_LOG="${TMP_DIR}/gpg-import.log"
case "${STREAMCRACK_GPG_PRIVATE_KEY}" in
  *'\n'*) printf '%b' "${STREAMCRACK_GPG_PRIVATE_KEY}" > "${PRIVATE_KEY_FILE}" ;;
  *) printf '%s\n' "${STREAMCRACK_GPG_PRIVATE_KEY}" > "${PRIVATE_KEY_FILE}" ;;
esac

if ! gpg --batch --import "${PRIVATE_KEY_FILE}" 2> "${GPG_IMPORT_LOG}"; then
  DECODED_KEY_FILE="${TMP_DIR}/streamcrack-private-key.base64"
  if base64 --decode "${PRIVATE_KEY_FILE}" > "${DECODED_KEY_FILE}" 2>/dev/null \
      && [[ -s "${DECODED_KEY_FILE}" ]] \
      && gpg --batch --import "${DECODED_KEY_FILE}" 2> "${GPG_IMPORT_LOG}"; then
    echo "Imported a base64-encoded OpenPGP secret key."
  else
    echo "Unable to import STREAMCRACK_GPG_PRIVATE_KEY as an OpenPGP secret key." >&2
    echo "Store the complete output of gpg --armor --export-secret-keys ${EXPECTED_FINGERPRINT} in that Actions secret." >&2
    echo "Do not use the public key, a key ID, a passphrase, or a truncated key block." >&2
    cat "${GPG_IMPORT_LOG}" >&2
    exit 1
  fi
fi

FINGERPRINT="$(gpg --batch --with-colons --fingerprint --list-secret-keys "${EXPECTED_FINGERPRINT}" \
  | awk -F: '$1 == "fpr" { print toupper($10); exit }')"
if [[ "${FINGERPRINT}" != "${EXPECTED_FINGERPRINT}" ]]; then
  echo "Signing key fingerprint mismatch. Expected ${EXPECTED_FINGERPRINT}; got ${FINGERPRINT:-<not found>}." >&2
  exit 1
fi

# Publish an ASCII-armored certificate with the .asc extension. Clients dearmor
# it locally into the binary keyring format expected by APT.
gpg --batch --armor --export "${FINGERPRINT}" > "${APT_ROOT}/streamcrack.asc"
chmod 0644 "${APT_ROOT}/streamcrack.asc"
gpg --batch --export "${FINGERPRINT}" > "${TMP_DIR}/streamcrack-keyring.gpg"

PACKAGE_DIR="${APT_ROOT}/pool/main/s/streamcrack"
INDEX_DIR="${APT_ROOT}/dists/${DIST}/${COMPONENT}/binary-${ARCH}"
DIST_DIR="${APT_ROOT}/dists/${DIST}"
mkdir -p "${INDEX_DIR}"

if ! find "${PACKAGE_DIR}" -maxdepth 1 -type f -name '*.deb' -print -quit | grep -q .; then
  echo "No .deb package found in ${PACKAGE_DIR}" >&2
  exit 1
fi

cd "${APT_ROOT}"
echo "APT: generating Packages index."
dpkg-scanpackages --arch "${ARCH}" "pool/main/s/streamcrack" /dev/null > "${INDEX_DIR}/Packages"
gzip -n -9 -c "${INDEX_DIR}/Packages" > "${INDEX_DIR}/Packages.gz"
echo "APT: generated Packages index ($(wc -c < "${INDEX_DIR}/Packages") bytes)."

if ! grep -q '^Package: streamcrack$' "${INDEX_DIR}/Packages"; then
  echo "The generated Packages index does not contain streamcrack." >&2
  cat "${INDEX_DIR}/Packages" >&2
  exit 1
fi
while IFS= read -r filename; do
  echo "APT: checking indexed package path ${filename}."
  [[ -f "${APT_ROOT}/${filename}" ]] || {
    echo "Packages index references a missing file: ${filename}" >&2
    exit 1
  }
done < <(awk '$1 == "Filename:" { print $2 }' "${INDEX_DIR}/Packages")
echo "APT: package index entries validated."

# Generate Release from a clean staging directory containing only the package
# indexes. This prevents apt-ftparchive from hashing stale Release/InRelease
# files and creating a self-referential or incomplete metadata document.
mkdir -p "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}"
cp "${INDEX_DIR}/Packages" "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}/Packages"
cp "${INDEX_DIR}/Packages.gz" "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}/Packages.gz"
VALID_UNTIL="$(date -u -R -d '+7 days')"

echo "APT: generating Release metadata (valid until ${VALID_UNTIL})."
RELEASE_RAW="${TMP_DIR}/Release"
apt-ftparchive \
  -o "APT::FTPArchive::Release::Origin=StreamCrack" \
  -o "APT::FTPArchive::Release::Label=StreamCrack" \
  -o "APT::FTPArchive::Release::Suite=${DIST}" \
  -o "APT::FTPArchive::Release::Codename=${DIST}" \
  -o "APT::FTPArchive::Release::Architectures=${ARCH}" \
  -o "APT::FTPArchive::Release::Components=${COMPONENT}" \
  -o "APT::FTPArchive::Release::Description=StreamCrack signed APT repository" \
  release "${RELEASE_STAGE}" > "${RELEASE_RAW}"

# apt-ftparchive does not emit Valid-Until from its Release options on all
# supported APT versions; insert the value explicitly before signing.
awk -v valid_until="${VALID_UNTIL}" '/^Date:/ { print; print "Valid-Until: " valid_until; next } { print }' \
  "${RELEASE_RAW}" > "${DIST_DIR}/Release"

echo "APT: generated Release metadata:"
cat "${DIST_DIR}/Release"

for expected in "Architectures: ${ARCH}" "Components: ${COMPONENT}"; do
  if ! grep -Fqx "${expected}" "${DIST_DIR}/Release"; then
    echo "Generated Release is missing required field: ${expected}" >&2
    exit 1
  fi
done
if ! grep -q '^SHA256:$' "${DIST_DIR}/Release"; then
  echo "Generated Release file has no SHA256 checksums." >&2
  exit 1
fi
if ! grep -q "^Valid-Until: ${VALID_UNTIL}$" "${DIST_DIR}/Release"; then
  echo "Generated Release file has no expected Valid-Until field." >&2
  exit 1
fi

GPG_ARGS=(--batch --yes --pinentry-mode loopback --local-user "${FINGERPRINT}")
if [[ -n "${STREAMCRACK_GPG_PASSPHRASE:-}" ]]; then
  printf '%s' "${STREAMCRACK_GPG_PASSPHRASE}" > "${PASSPHRASE_FILE}"
  chmod 0600 "${PASSPHRASE_FILE}"
  GPG_ARGS+=(--passphrase-file "${PASSPHRASE_FILE}")
fi

gpg "${GPG_ARGS[@]}" --armor --clearsign \
  --output "${DIST_DIR}/InRelease" "${DIST_DIR}/Release"
gpg "${GPG_ARGS[@]}" --armor --detach-sign \
  --output "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

# Verify both published signature forms before any commit or deployment.
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" "${DIST_DIR}/InRelease"
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" \
  "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

echo "APT repository generated and signatures verified."
echo "Distribution: ${DIST}; component: ${COMPONENT}; architecture: ${ARCH}"
awk '/^Package: / || /^Version: / || /^Filename: / { print }' "${INDEX_DIR}/Packages"
 "${INDEX_DIR}/Packages"; then
  echo "The generated Packages index does not contain streamcrack." >&2
  cat "${INDEX_DIR}/Packages" >&2
  exit 1
fi
while IFS= read -r filename; do
  echo "APT: checking indexed package path ${filename}."
  [[ -f "${APT_ROOT}/${filename}" ]] || {
    echo "Packages index references a missing file: ${filename}" >&2
    exit 1
  }
done < <(awk '$1 == "Filename:" { print $2 }' "${INDEX_DIR}/Packages")
echo "APT: package index entries validated."

# Generate Release from a clean staging directory containing only the package
# indexes. This prevents apt-ftparchive from hashing stale Release/InRelease
# files and creating a self-referential or incomplete metadata document.
mkdir -p "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}"
cp "${INDEX_DIR}/Packages" "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}/Packages"
cp "${INDEX_DIR}/Packages.gz" "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}/Packages.gz"
VALID_UNTIL="$(date -u -R -d '+7 days')"

apt-ftparchive \
  -o "APT::FTPArchive::Release::Origin=StreamCrack" \
  -o "APT::FTPArchive::Release::Label=StreamCrack" \
  -o "APT::FTPArchive::Release::Suite=${DIST}" \
  -o "APT::FTPArchive::Release::Codename=${DIST}" \
  -o "APT::FTPArchive::Release::Architectures=${ARCH}" \
  -o "APT::FTPArchive::Release::Components=${COMPONENT}" \
  -o "APT::FTPArchive::Release::Description=StreamCrack signed APT repository" \
  -o "APT::FTPArchive::Release::Valid-Until=${VALID_UNTIL}" \
  release "${RELEASE_STAGE}" > "${DIST_DIR}/Release"

grep -q '^SHA256:$' "${DIST_DIR}/Release" || {
  echo "Generated Release file has no SHA256 checksums." >&2
  exit 1
}
grep -q "^Architectures: ${ARCH}$" "${DIST_DIR}/Release"
grep -q "^Components: ${COMPONENT}$" "${DIST_DIR}/Release"
grep -q '^Valid-Until: ' "${DIST_DIR}/Release"

GPG_ARGS=(--batch --yes --pinentry-mode loopback --local-user "${FINGERPRINT}")
if [[ -n "${STREAMCRACK_GPG_PASSPHRASE:-}" ]]; then
  printf '%s' "${STREAMCRACK_GPG_PASSPHRASE}" > "${PASSPHRASE_FILE}"
  chmod 0600 "${PASSPHRASE_FILE}"
  GPG_ARGS+=(--passphrase-file "${PASSPHRASE_FILE}")
fi

gpg "${GPG_ARGS[@]}" --armor --clearsign \
  --output "${DIST_DIR}/InRelease" "${DIST_DIR}/Release"
gpg "${GPG_ARGS[@]}" --armor --detach-sign \
  --output "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

# Verify both published signature forms before any commit or deployment.
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" "${DIST_DIR}/InRelease"
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" \
  "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

echo "APT repository generated and signatures verified."
echo "Distribution: ${DIST}; component: ${COMPONENT}; architecture: ${ARCH}"
awk '/^Package: / || /^Version: / || /^Filename: / { print }' "${INDEX_DIR}/Packages"
 "${DIST_DIR}/Release"; then
  echo "Generated Release file has no SHA256 checksums." >&2
  exit 1
fi
if ! grep -q '^Valid-Until: ' "${DIST_DIR}/Release"; then
  echo "Generated Release file has no Valid-Until field." >&2
  exit 1
fi

GPG_ARGS=(--batch --yes --pinentry-mode loopback --local-user "${FINGERPRINT}")
if [[ -n "${STREAMCRACK_GPG_PASSPHRASE:-}" ]]; then
  printf '%s' "${STREAMCRACK_GPG_PASSPHRASE}" > "${PASSPHRASE_FILE}"
  chmod 0600 "${PASSPHRASE_FILE}"
  GPG_ARGS+=(--passphrase-file "${PASSPHRASE_FILE}")
fi

gpg "${GPG_ARGS[@]}" --armor --clearsign \
  --output "${DIST_DIR}/InRelease" "${DIST_DIR}/Release"
gpg "${GPG_ARGS[@]}" --armor --detach-sign \
  --output "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

# Verify both published signature forms before any commit or deployment.
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" "${DIST_DIR}/InRelease"
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" \
  "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

echo "APT repository generated and signatures verified."
echo "Distribution: ${DIST}; component: ${COMPONENT}; architecture: ${ARCH}"
awk '/^Package: / || /^Version: / || /^Filename: / { print }' "${INDEX_DIR}/Packages"
 "${INDEX_DIR}/Packages"; then
  echo "The generated Packages index does not contain streamcrack." >&2
  cat "${INDEX_DIR}/Packages" >&2
  exit 1
fi
while IFS= read -r filename; do
  echo "APT: checking indexed package path ${filename}."
  [[ -f "${APT_ROOT}/${filename}" ]] || {
    echo "Packages index references a missing file: ${filename}" >&2
    exit 1
  }
done < <(awk '$1 == "Filename:" { print $2 }' "${INDEX_DIR}/Packages")
echo "APT: package index entries validated."

# Generate Release from a clean staging directory containing only the package
# indexes. This prevents apt-ftparchive from hashing stale Release/InRelease
# files and creating a self-referential or incomplete metadata document.
mkdir -p "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}"
cp "${INDEX_DIR}/Packages" "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}/Packages"
cp "${INDEX_DIR}/Packages.gz" "${RELEASE_STAGE}/${COMPONENT}/binary-${ARCH}/Packages.gz"
VALID_UNTIL="$(date -u -R -d '+7 days')"

apt-ftparchive \
  -o "APT::FTPArchive::Release::Origin=StreamCrack" \
  -o "APT::FTPArchive::Release::Label=StreamCrack" \
  -o "APT::FTPArchive::Release::Suite=${DIST}" \
  -o "APT::FTPArchive::Release::Codename=${DIST}" \
  -o "APT::FTPArchive::Release::Architectures=${ARCH}" \
  -o "APT::FTPArchive::Release::Components=${COMPONENT}" \
  -o "APT::FTPArchive::Release::Description=StreamCrack signed APT repository" \
  -o "APT::FTPArchive::Release::Valid-Until=${VALID_UNTIL}" \
  release "${RELEASE_STAGE}" > "${DIST_DIR}/Release"

grep -q '^SHA256:$' "${DIST_DIR}/Release" || {
  echo "Generated Release file has no SHA256 checksums." >&2
  exit 1
}
grep -q "^Architectures: ${ARCH}$" "${DIST_DIR}/Release"
grep -q "^Components: ${COMPONENT}$" "${DIST_DIR}/Release"
grep -q '^Valid-Until: ' "${DIST_DIR}/Release"

GPG_ARGS=(--batch --yes --pinentry-mode loopback --local-user "${FINGERPRINT}")
if [[ -n "${STREAMCRACK_GPG_PASSPHRASE:-}" ]]; then
  printf '%s' "${STREAMCRACK_GPG_PASSPHRASE}" > "${PASSPHRASE_FILE}"
  chmod 0600 "${PASSPHRASE_FILE}"
  GPG_ARGS+=(--passphrase-file "${PASSPHRASE_FILE}")
fi

gpg "${GPG_ARGS[@]}" --armor --clearsign \
  --output "${DIST_DIR}/InRelease" "${DIST_DIR}/Release"
gpg "${GPG_ARGS[@]}" --armor --detach-sign \
  --output "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

# Verify both published signature forms before any commit or deployment.
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" "${DIST_DIR}/InRelease"
gpgv --keyring "${TMP_DIR}/streamcrack-keyring.gpg" \
  "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"

echo "APT repository generated and signatures verified."
echo "Distribution: ${DIST}; component: ${COMPONENT}; architecture: ${ARCH}"
awk '/^Package: / || /^Version: / || /^Filename: / { print }' "${INDEX_DIR}/Packages"
