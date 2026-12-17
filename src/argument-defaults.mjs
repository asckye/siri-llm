import { DEFAULT_ACCOUNT_TEXT } from "./config.mjs";
import { DEFAULT_PROVIDER, PROVIDERS } from "./providers.mjs";

/**
 * 模块参数的名称与默认值（运行时和构建时共用）。
 * 说明文字（desc）只在生成配置文件（src/module.mjs）时使用，拆开后不会被打进运行时脚本里占用体积。
 */
export const ARGUMENT_DEFAULTS = [
	{ name: "Provider", value: DEFAULT_PROVIDER },
	...["grok", "claude", "openai", "codex", "gemini", "deepseek"].flatMap(id => {
		const { arg, model } = PROVIDERS[id];
		return [
			{ name: `${arg}Key`, value: "" },
			{ name: `${arg}Model`, value: model },
		];
	}),
	{ name: "RelayURL", value: "" },
	{ name: "RelayKey", value: "" },
	{ name: "RelayModel", value: "" },
	{ name: "RelayFormat", value: "openai" },
	{ name: "WebSearch", value: "0" },
	{ name: "ImageProvider", value: "" },
	{ name: "ImageModel", value: "" },
	{ name: "SystemPrompt", value: "" },
	{ name: "ComposePrompt", value: "" },
	{ name: "VisionPrompt", value: "" },
	{ name: "MaxTokens", value: "" },
	{ name: "Timeout", value: "60" },
	{ name: "Policy", value: "" },
	{ name: "AccountText", value: DEFAULT_ACCOUNT_TEXT },
	{ name: "ShowModel", value: "0" },
	{ name: "EnableChat", value: "1" },
	{ name: "EnableCompose", value: "1" },
	{ name: "EnableVision", value: "1" },
	{ name: "EnableAccount", value: "1" },
	{ name: "LogLevel", value: "WARN" },
];
