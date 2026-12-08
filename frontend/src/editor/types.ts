import type { components } from "../api/schema";

export type Project = components["schemas"]["NetworkProject"];
export type NetNode = components["schemas"]["NetworkNode"];
export type NetEdge = components["schemas"]["NetworkEdge"];
export type NetInterface = components["schemas"]["NetworkInterface"];
export type DeviceType = components["schemas"]["DeviceType"];
export type ConnectionType = NetEdge["connection_type"];
export type JsonValue = components["schemas"]["JsonValue"];
