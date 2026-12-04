import { installPlatformRuntime } from "./platform/runtime.js";
import { nativeRuntime } from "./platform/native.js";

installPlatformRuntime(nativeRuntime);

export * from "./api.js";
