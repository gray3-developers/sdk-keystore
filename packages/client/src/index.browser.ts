import { installPlatformRuntime } from "./platform/runtime.js";
import { browserRuntime } from "./platform/browser.js";

installPlatformRuntime(browserRuntime);

export * from "./api.js";
