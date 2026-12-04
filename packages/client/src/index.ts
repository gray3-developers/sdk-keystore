import { installPlatformRuntime } from "./platform/runtime.js";
import { nodeRuntime } from "./platform/node.js";

installPlatformRuntime(nodeRuntime);

export * from "./api.js";
