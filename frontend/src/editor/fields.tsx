import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import type { ColumnDef } from "./deviceTypes";
import { cellError } from "./validateProject";
import type { JsonValue } from "./types";

type DraftProps<T> = {
  label: string;
  value: T;
  format: (v: T) => string;
  parse: (s: string) => T;
  onCommit: (v: T) => void;
  placeholder?: string;
  error?: string | null;
  help?: ReactNode;
  multiline?: boolean;
};

/**
 * Champ qui garde le texte saisi tel quel (virgules, espaces…) et ne transmet que la
 * valeur analysée : la saisie n'est pas « réécrite » pendant la frappe.
 */
export function DraftField<T>({ label, value, format, parse, onCommit, placeholder, error, help, multiline }: DraftProps<T>) {
  const id = useId();
  const [text, setText] = useState(() => format(value));
  const last = useRef(value);
  useEffect(() => {
    if (format(value) !== format(last.current)) setText(format(value));
    last.current = value;
  }, [value, format]);
  const common = {
    id, value: text, placeholder,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": error || help ? `${id}-desc` : undefined,
    onChange: (e: { target: { value: string } }) => {
      setText(e.target.value);
      const v = parse(e.target.value);
      last.current = v;
      onCommit(v);
    },
  };
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {multiline ? <textarea rows={6} spellCheck={false} {...common} /> : <input type="text" {...common} />}
      {(error || help) && (
        <p id={`${id}-desc`} className={error ? "field-error" : "field-help"}>{error ?? help}</p>
      )}
    </div>
  );
}

export const text = { format: (v: string | null | undefined) => v ?? "", parse: (s: string) => s };
export const optionalText = { format: (v: string | null | undefined) => v ?? "", parse: (s: string) => (s.trim() ? s.trim() : null) };

export function SelectField({ label, value, options, onChange }: {
  label: string; value: string; options: { value: string; label: string }[]; onChange: (v: string) => void;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
    </div>
  );
}

type Row = Record<string, JsonValue>;

export function RowsField({ label, rows, columns, addLabel, onChange }: {
  label: string; rows: Row[]; columns: ColumnDef[]; addLabel: string; onChange: (rows: Row[]) => void;
}) {
  const set = (r: number, key: string, v: JsonValue) =>
    onChange(rows.map((row, i) => (i === r ? { ...row, [key]: v } : row)));
  return (
    <fieldset className="rows-field">
      <legend>{label}</legend>
      {rows.length === 0 && <p className="field-help">Aucune entrée.</p>}
      {rows.map((row, r) => (
        <div className="row" key={r}>
          {columns.map((col) => {
            const v = row[col.key];
            const err = cellError(col, v);
            const name = `${col.label} (ligne ${r + 1})`;
            if (col.kind === "select") {
              return (
                <select key={col.key} aria-label={name} value={String(v ?? col.options[0].value)}
                        onChange={(e) => set(r, col.key, e.target.value)}>
                  {col.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                </select>
              );
            }
            return (
              <input key={col.key} aria-label={name} placeholder={col.label} title={err ?? undefined}
                     aria-invalid={err ? true : undefined}
                     inputMode={col.kind === "number" ? "numeric" : undefined}
                     value={v == null ? "" : String(v)}
                     onChange={(e) => {
                       const s = e.target.value;
                       set(r, col.key, col.kind === "number" ? (s.trim() === "" ? null : /^\d+$/.test(s.trim()) ? Number(s) : s) : s);
                     }} />
            );
          })}
          <button type="button" className="icon-button" aria-label={`Supprimer la ligne ${r + 1}`}
                  onClick={() => onChange(rows.filter((_, i) => i !== r))}>×</button>
        </div>
      ))}
      <button type="button" className="link-button"
              onClick={() => onChange([...rows, Object.fromEntries(columns.map((c) => [c.key, c.kind === "select" ? c.options[0].value : null]))])}>
        {addLabel}
      </button>
    </fieldset>
  );
}
