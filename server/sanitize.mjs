// Strict zero-value sanitization and input checks for 1Password CLI data.
// Never pass raw field values, notes, OTPs, keys, or URL credentials through these functions.

const PASSKEY_TYPES = new Set(["PASSKEY", "FIDO2"]);

/**
 * Strip userinfo, query parameters, and fragments from a URL string.
 * Return null when the input is not a parsable HTTP(S) or standard URL.
 */
export function sanitizeUrl(raw) {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    const pathname = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "";
    return `${parsed.protocol}//${parsed.host}${pathname}`;
  } catch {
    return null;
  }
}

function sanitizeUrls(urls) {
  if (!Array.isArray(urls)) {
    return [];
  }
  const seen = new Set();
  const out = [];
  for (const entry of urls) {
    const raw = typeof entry === "string" ? entry : entry?.href;
    const clean = sanitizeUrl(raw);
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

/**
 * Return only non-secret vault metadata.
 */
export function sanitizeVault(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const result = {
    id: String(raw.id ?? ""),
    name: String(raw.name ?? ""),
  };
  if (typeof raw.content_version === "number") {
    result.content_version = raw.content_version;
  }
  if (typeof raw.items === "number") {
    result.items = raw.items;
  }
  if (typeof raw.created_at === "string") {
    result.created_at = raw.created_at;
  }
  if (typeof raw.updated_at === "string") {
    result.updated_at = raw.updated_at;
  }
  return result;
}

/**
 * Return only non-secret item summary metadata.
 * Omit `additional_information` because it can hold usernames or emails.
 */
export function sanitizeItemSummary(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const result = {
    id: String(raw.id ?? ""),
    title: String(raw.title ?? ""),
    category: String(raw.category ?? ""),
    vault: {
      id: String(raw.vault?.id ?? ""),
      name: String(raw.vault?.name ?? ""),
    },
    tags: Array.isArray(raw.tags) ? raw.tags.map((t) => String(t)) : [],
    favorite: Boolean(raw.favorite),
    urls: sanitizeUrls(raw.urls),
  };
  if (typeof raw.created_at === "string") {
    result.created_at = raw.created_at;
  }
  if (typeof raw.updated_at === "string") {
    result.updated_at = raw.updated_at;
  }
  if (typeof raw.version === "number") {
    result.version = raw.version;
  }
  return result;
}

function buildReference(vaultRef, itemRef, sectionLabel, fieldLabelOrId) {
  const parts = [vaultRef, itemRef];
  if (sectionLabel) {
    parts.push(sectionLabel);
  }
  parts.push(fieldLabelOrId);
  return `op://${parts.join("/")}`;
}

function isSafeReference(value) {
  return (
    typeof value === "string" &&
    value.startsWith("op://") &&
    !/[\r\n\0]/.test(value) &&
    value.split("/").length >= 5
  );
}

/**
 * Check whether an item JSON object contains a passkey field.
 */
export function itemHasPasskey(raw) {
  if (!raw || !Array.isArray(raw.fields)) {
    return false;
  }
  for (const field of raw.fields) {
    const type = String(field?.type ?? "").toUpperCase();
    const purpose = String(field?.purpose ?? "").toUpperCase();
    if (PASSKEY_TYPES.has(type) || purpose === "PASSKEY") {
      return true;
    }
  }
  return false;
}

/**
 * Return only field metadata and its `op://` reference.
 * Never include any field value, OTP, SSH format, or password detail.
 */
export function sanitizeField(rawField, vaultRef, itemRef, sectionMap) {
  if (!rawField || typeof rawField !== "object") {
    return null;
  }
  const id = String(rawField.id ?? "");
  const label = String(rawField.label ?? id);
  const type = String(rawField.type ?? "UNKNOWN");
  const sectionId = rawField.section?.id ? String(rawField.section.id) : "";
  const sectionLabel =
    rawField.section?.label
      ? String(rawField.section.label)
      : sectionId && sectionMap.has(sectionId)
        ? sectionMap.get(sectionId)
        : "";

  const reference = isSafeReference(rawField.reference)
    ? rawField.reference
    : buildReference(vaultRef, itemRef, sectionLabel, label || id);

  const hasValue =
    (typeof rawField.value === "string" && rawField.value.length > 0) ||
    (typeof rawField.totp === "string" && rawField.totp.length > 0) ||
    (rawField.value !== null &&
      rawField.value !== undefined &&
      typeof rawField.value !== "string");

  const result = {
    id,
    label,
    type,
    reference,
    has_value: Boolean(hasValue),
  };
  if (typeof rawField.purpose === "string" && rawField.purpose.length > 0) {
    result.purpose = rawField.purpose;
  }
  if (sectionId || sectionLabel) {
    result.section = {
      id: sectionId,
      label: sectionLabel,
    };
  }
  return result;
}

function sanitizeFileEntry(rawFile, vaultRef, itemRef, sectionMap) {
  if (!rawFile || typeof rawFile !== "object") {
    return null;
  }
  const id = String(rawFile.id ?? "");
  const name = String(rawFile.name ?? id);
  const sectionId = rawFile.section?.id ? String(rawFile.section.id) : "";
  const sectionLabel =
    rawFile.section?.label
      ? String(rawFile.section.label)
      : sectionId && sectionMap.has(sectionId)
        ? sectionMap.get(sectionId)
        : "";
  const reference = isSafeReference(rawFile.reference)
    ? rawFile.reference
    : buildReference(vaultRef, itemRef, sectionLabel, name || id);

  const result = {
    id,
    name,
    reference,
  };
  if (typeof rawFile.size === "number") {
    result.size = rawFile.size;
  }
  if (sectionId || sectionLabel) {
    result.section = {
      id: sectionId,
      label: sectionLabel,
    };
  }
  return result;
}

/**
 * Return strict zero-value metadata for a full 1Password item object.
 */
export function sanitizeItem(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const vaultId = String(raw.vault?.id ?? "");
  const vaultName = String(raw.vault?.name ?? "");
  const vaultRef = vaultName || vaultId;
  const itemRef = String(raw.title ?? raw.id ?? "");

  const sections = [];
  const sectionMap = new Map();
  if (Array.isArray(raw.sections)) {
    for (const sec of raw.sections) {
      if (sec && typeof sec === "object") {
        const sId = String(sec.id ?? "");
        const sLabel = String(sec.label ?? "");
        sections.push({ id: sId, label: sLabel });
        if (sId) {
          sectionMap.set(sId, sLabel);
        }
      }
    }
  }

  const fields = Array.isArray(raw.fields)
    ? raw.fields
        .map((f) => sanitizeField(f, vaultRef, itemRef, sectionMap))
        .filter(Boolean)
    : [];

  const files = Array.isArray(raw.files)
    ? raw.files
        .map((f) => sanitizeFileEntry(f, vaultRef, itemRef, sectionMap))
        .filter(Boolean)
    : [];

  const result = {
    id: String(raw.id ?? ""),
    title: String(raw.title ?? ""),
    category: String(raw.category ?? ""),
    vault: {
      id: vaultId,
      name: vaultName,
    },
    tags: Array.isArray(raw.tags) ? raw.tags.map((t) => String(t)) : [],
    favorite: Boolean(raw.favorite),
    urls: sanitizeUrls(raw.urls),
    has_passkey: itemHasPasskey(raw),
    sections,
    fields,
    files,
  };
  if (typeof raw.created_at === "string") {
    result.created_at = raw.created_at;
  }
  if (typeof raw.updated_at === "string") {
    result.updated_at = raw.updated_at;
  }
  if (typeof raw.version === "number") {
    result.version = raw.version;
  }
  return result;
}

/**
 * Return only non-secret metadata for a 1Password document item.
 */
export function sanitizeDocument(raw, vaultHint = "") {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const vaultId = String(raw.vault?.id ?? "");
  const vaultName = String(raw.vault?.name ?? vaultHint ?? "");
  const title = String(raw.title ?? "");
  return {
    id: String(raw.id ?? raw.uuid ?? ""),
    title,
    vault: {
      id: vaultId,
      name: vaultName,
    },
    tags: Array.isArray(raw.tags) ? raw.tags.map((t) => String(t)) : [],
    created_at: typeof raw.created_at === "string" ? raw.created_at : undefined,
    updated_at: typeof raw.updated_at === "string" ? raw.updated_at : undefined,
  };
}

/**
 * Return only non-secret account identity from `op whoami --format json`.
 */
export function sanitizeWhoami(raw) {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  return {
    url: sanitizeUrl(raw.url) ?? String(raw.url ?? ""),
    account_uuid: String(raw.account_uuid ?? ""),
    user_uuid: String(raw.user_uuid ?? ""),
    shorthand: typeof raw.shorthand === "string" ? raw.shorthand : undefined,
  };
}

/**
 * Replace any known secret string in a text message with `[REDACTED]`.
 */
export function scrubSecretsFromText(text, secrets = []) {
  if (typeof text !== "string" || !text) {
    return "";
  }
  let output = text;
  const sorted = [...new Set(secrets.filter((s) => typeof s === "string" && s.length >= 4))].sort(
    (a, b) => b.length - a.length,
  );
  for (const secret of sorted) {
    output = output.split(secret).join("[REDACTED]");
  }
  return output;
}

/**
 * Check that a string is a valid 1Password secret reference (`op://vault/item/field`).
 */
export function validateSecretRef(ref) {
  if (typeof ref !== "string") {
    return { ok: false, error: "Secret reference must be a string." };
  }
  if (/[\r\n\0]/.test(ref)) {
    return { ok: false, error: "Secret reference must not contain control characters." };
  }
  if (!ref.startsWith("op://")) {
    return { ok: false, error: "Secret reference must start with `op://`." };
  }
  const rest = ref.slice("op://".length);
  const parts = rest.split("/").filter((p) => p.length > 0);
  if (parts.length < 3) {
    return {
      ok: false,
      error: "Secret reference format is not correct. Use `op://<vault>/<item>/<field>`.",
    };
  }
  return { ok: true };
}

/**
 * Check that a string is a safe environment variable name.
 */
export function validateEnvName(name) {
  if (typeof name !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    return {
      ok: false,
      error: "Environment variable name is not correct. Use letters, digits, and underscores.",
    };
  }
  return { ok: true };
}

function makeSlugId(prefix, label) {
  const base = String(label || "field")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return `${prefix}_${base || "item"}_${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * Apply out-of-band field values to a 1Password item JSON template in memory.
 * Do not modify passkey fields or downgrade an existing `CONCEALED` field type.
 */
export function applyFieldUpdatesToTemplate(itemJson, updates) {
  const clone = structuredClone(itemJson);
  if (!Array.isArray(clone.sections)) {
    clone.sections = [];
  }
  if (!Array.isArray(clone.fields)) {
    clone.fields = [];
  }

  for (const update of updates) {
    const label = String(update.field_label ?? "").trim();
    if (!label) {
      continue;
    }
    const sectionLabel = String(update.section_label ?? "").trim();
    const requestedType = String(update.field_type ?? "CONCEALED").toUpperCase();
    const value = String(update.value ?? "");

    let targetSection = null;
    if (sectionLabel) {
      targetSection = clone.sections.find(
        (s) =>
          String(s.label ?? "").toLowerCase() === sectionLabel.toLowerCase() ||
          String(s.id ?? "").toLowerCase() === sectionLabel.toLowerCase(),
      );
      if (!targetSection) {
        targetSection = {
          id: makeSlugId("sec", sectionLabel),
          label: sectionLabel,
        };
        clone.sections.push(targetSection);
      }
    }

    const matchIndex = clone.fields.findIndex((f) => {
      const fLabel = String(f.label ?? "").toLowerCase();
      const fId = String(f.id ?? "").toLowerCase();
      const nameMatch = fLabel === label.toLowerCase() || fId === label.toLowerCase();
      if (!nameMatch) {
        return false;
      }
      if (!sectionLabel) {
        return !f.section || !f.section.id;
      }
      const fSecLabel = String(f.section?.label ?? "").toLowerCase();
      const fSecId = String(f.section?.id ?? "").toLowerCase();
      return (
        fSecLabel === sectionLabel.toLowerCase() ||
        fSecId === String(targetSection?.id ?? "").toLowerCase()
      );
    });

    if (matchIndex >= 0) {
      const existing = clone.fields[matchIndex];
      existing.value = value;
      if (
        requestedType &&
        String(existing.type ?? "").toUpperCase() !== "CONCEALED" &&
        !existing.purpose
      ) {
        existing.type = requestedType;
      }
    } else if (label.toLowerCase() === "notesplain" && !sectionLabel) {
      clone.fields.push({
        id: "notesPlain",
        type: "STRING",
        purpose: "NOTES",
        label: "notesPlain",
        value,
      });
    } else {
      const newField = {
        id: makeSlugId("fld", label),
        label,
        type: requestedType || "CONCEALED",
        value,
      };
      if (targetSection) {
        newField.section = {
          id: targetSection.id,
          label: targetSection.label,
        };
      }
      clone.fields.push(newField);
    }
  }

  return clone;
}
