import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { memo } from "react";
import { deviceDef } from "./deviceTypes";
import type { NetNode } from "./types";

export type DeviceFlowNode = Node<{ node: NetNode; problem: boolean }, "device">;

function DeviceNodeView({ data, selected }: NodeProps<DeviceFlowNode>) {
  const { node, problem } = data;
  const def = deviceDef(node.device_type);
  const ip = node.interfaces.flatMap((i) => i.ip_addresses)[0];
  return (
    <div className={`device-node${selected ? " selected" : ""}${problem ? " has-problem" : ""}`}
         aria-label={`${def.label} ${node.name}`}>
      <Handle type="target" position={Position.Top} />
      <span className="device-badge" style={{ background: def.color }} aria-hidden="true">{def.short}</span>
      <span className="device-text">
        <span className="device-name">{node.name}</span>
        <span className="device-meta">{ip ?? def.label}</span>
      </span>
      <Handle type="source" position={Position.Bottom} />
    </div>
  );
}

export const DeviceNode = memo(DeviceNodeView);
