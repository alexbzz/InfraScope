import { DEVICE_TYPES } from "./deviceTypes";
import type { DeviceType } from "./types";

export const DRAG_MIME = "application/x-infrascope-device";

type Props = { onAdd: (type: DeviceType) => void };

/** Glisser un équipement sur le canvas, ou cliquer (clavier) pour l'ajouter au centre. */
export function Palette({ onAdd }: Props) {
  return (
    <aside className="palette" aria-label="Équipements">
      <h2>Équipements</h2>
      <p className="hint">Glissez sur le canvas ou cliquez pour ajouter.</p>
      <ul>
        {DEVICE_TYPES.map((d) => (
          <li key={d.type}>
            <button
              type="button"
              draggable
              onDragStart={(e) => {
                e.dataTransfer.setData(DRAG_MIME, d.type);
                e.dataTransfer.effectAllowed = "copy";
              }}
              onClick={() => onAdd(d.type)}
            >
              <span className="device-badge" style={{ background: d.color }} aria-hidden="true">{d.short}</span>
              {d.label}
            </button>
          </li>
        ))}
      </ul>
    </aside>
  );
}
