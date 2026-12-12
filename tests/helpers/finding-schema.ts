/** The finding-object schema and the small validator the tests share. */
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const schema = JSON.parse(
  readFileSync(join(root, "docs", "finding-object.schema.json"), "utf8"),
) as Schema;

export type Schema = {
  type?: string;
  const?: unknown;
  enum?: unknown[];
  required?: string[];
  additionalProperties?: boolean;
  properties?: Record<string, Schema>;
  items?: Schema;
  minimum?: number;
  minLength?: number;
  $defs?: Record<string, Schema>;
  $ref?: string;
};

export function resolve(s: Schema, rootSchema: Schema): Schema {
  if (!s.$ref) return s;
  const name = s.$ref.replace("#/$defs/", "");
  const def = rootSchema.$defs?.[name];
  if (!def) throw new Error(`schema $ref not found: ${s.$ref}`);
  return def;
}

export function validate(data: unknown, s: Schema, path: string, rootSchema: Schema, errors: string[]): void {
  const spec = resolve(s, rootSchema);
  if (spec.type === "object") {
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      errors.push(`${path}: expected object`);
      return;
    }
    const obj = data as Record<string, unknown>;
    for (const key of spec.required ?? []) {
      if (!(key in obj)) errors.push(`${path}: missing ${key}`);
    }
    if (spec.additionalProperties === false) {
      const allowed = new Set(Object.keys(spec.properties ?? {}));
      for (const key of Object.keys(obj)) {
        if (!allowed.has(key)) errors.push(`${path}: unexpected ${key}`);
      }
    }
    for (const [key, child] of Object.entries(spec.properties ?? {})) {
      if (key in obj) validate(obj[key], child, `${path}.${key}`, rootSchema, errors);
    }
    return;
  }
  if (spec.type === "array") {
    if (!Array.isArray(data)) {
      errors.push(`${path}: expected array`);
      return;
    }
    if (spec.items) {
      data.forEach((item, i) => validate(item, spec.items as Schema, `${path}[${i}]`, rootSchema, errors));
    }
    return;
  }
  if (spec.type === "string" && typeof data !== "string") errors.push(`${path}: expected string`);
  if (spec.type === "boolean" && typeof data !== "boolean") errors.push(`${path}: expected boolean`);
  if (spec.type === "integer" && (!Number.isInteger(data) || typeof data !== "number")) {
    errors.push(`${path}: expected integer`);
  }
  if (typeof spec.minLength === "number" && typeof data === "string" && data.length < spec.minLength) {
    errors.push(`${path}: shorter than ${spec.minLength}`);
  }
  if (typeof spec.minimum === "number" && typeof data === "number" && data < spec.minimum) {
    errors.push(`${path}: below ${spec.minimum}`);
  }
  if (spec.const !== undefined && data !== spec.const) errors.push(`${path}: expected ${JSON.stringify(spec.const)}`);
  if (spec.enum && !spec.enum.includes(data)) errors.push(`${path}: not in enum`);
}

export function assertSchema(data: unknown): void {
  const errors: string[] = [];
  validate(data, schema, "$", schema, errors);
  assert.deepEqual(errors, [], errors.join("\n"));
}
