// Canonical runtime type guards and conversions for parsed JSON/TOML input.

import type { Node as JsonNode } from 'jsonc-parser';

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The `properties` object of a JSON schema, or undefined when absent or malformed. */
export function schemaProperties(schema: unknown): Record<string, unknown> | undefined {
  if (!isRecord(schema) || !isRecord(schema.properties)) return undefined;
  return schema.properties;
}

/**
 * Set an own enumerable property. Plain assignment treats the key "__proto__"
 * as the prototype setter, so a key with that name would silently vanish from
 * Object.entries and from every scan that iterates the parsed input.
 */
export function setOwn<T>(o: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(o, key, { value, enumerable: true, writable: true, configurable: true });
}

/** Plain value of a jsonc-parser syntax tree node. */
export function jsonNodeValue(node: JsonNode): unknown {
  if (node.type === 'object') {
    const o: Record<string, unknown> = {};
    for (const prop of node.children ?? []) {
      const [k, v] = prop.children ?? [];
      if (k && v) setOwn(o, String(k.value), jsonNodeValue(v));
    }
    return o;
  }
  if (node.type === 'array') return (node.children ?? []).map(jsonNodeValue);
  return node.value;
}
