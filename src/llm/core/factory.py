from __future__ import annotations

from src.config.config import (
    Backend,
    Config,
)

from src.llm.providers.anthropic import AnthropicClient
from src.llm.core.client import Client
from src.llm.providers.gemini import GeminiClient
from src.llm.providers.openai import OpenAIClient

from src.llm.providers import (
    ANTHROPIC_DEFAULT_BASE_URL,
    ANTHROPIC_DEFAULT_MODEL,
    DEEPSEEK_DEFAULT_BASE_URL,
    DEEPSEEK_DEFAULT_MODEL,
    GEMINI_DEFAULT_BASE_URL,
    GEMINI_DEFAULT_MODEL,
    GROQ_DEFAULT_BASE_URL,
    GROQ_DEFAULT_MODEL,
    KIMI_DEFAULT_BASE_URL,
    KIMI_DEFAULT_MAX_TOKENS,
    KIMI_DEFAULT_MODEL,
    OPENROUTER_DEFAULT_BASE_URL,
    OPENROUTER_DEFAULT_MODEL,
    OPENAI_DEFAULT_BASE_URL,
    OPENAI_DEFAULT_MODEL,
    validate_base_url,
)


# Tạo LLM Client từ cấu hình hiệu lực theo backend thật, không theo tên hiển thị của hồ sơ.
def new_from_config(
    cfg: Config,
) -> Client:

    # Chuẩn hóa định danh backend và lấy các tùy chọn sinh dùng chung.
    backend = (
        cfg.backend.value
        if isinstance(cfg.backend, Backend)
        else cfg.backend
    )

    gen = {
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
    }

    # Kiểm tra URL tùy chỉnh trước khi chuyển cấu hình sang client.
    if cfg.base_url:
        validate_base_url(cfg.base_url)

    match backend:

        case "":

            raise ValueError(
                "no LLM backend configured"
            )


        # Chế độ OpenAI-compatible cần URL tường minh và giữ nhãn giao thức riêng.
        case "openai-compat":

            if not cfg.base_url:
                raise ValueError(
                    "openai-compat backend requires base_url"
                )

            return OpenAIClient(
                cfg.base_url,
                cfg.api_key,
                cfg.model,
                "openai-compat",
                {},
                gen,
            )


        # Các Provider chính thức dùng khóa, URL và mô hình mặc định riêng dù có chung lớp vận chuyển.
        case "openai":

            if not cfg.api_key:
                raise ValueError("openai backend requires api_key or OPENAI_API_KEY")

            return OpenAIClient(
                cfg.base_url or OPENAI_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or OPENAI_DEFAULT_MODEL,
                "openai",
                {},
                gen,
            )


        case "kimi":

            if not cfg.api_key:
                raise ValueError(
                    "kimi backend requires api_key or MOONSHOT_API_KEY"
                )

            return OpenAIClient(
                cfg.base_url or KIMI_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or KIMI_DEFAULT_MODEL,
                "kimi",
                {},
                {
                    "temperature": cfg.temperature,
                    "max_tokens": (
                        cfg.max_tokens
                        if cfg.max_tokens is not None
                        else KIMI_DEFAULT_MAX_TOKENS
                    ),
                },
            )


        case "groq":

            if not cfg.api_key:
                raise ValueError(
                    "groq backend requires api_key or GROQ_API_KEY"
                )

            return OpenAIClient(
                cfg.base_url or GROQ_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or GROQ_DEFAULT_MODEL,
                "groq",
                {},
                gen,
            )


        case "openrouter":

            if not cfg.api_key:
                raise ValueError(
                    "openrouter backend requires api_key or OPENROUTER_API_KEY"
                )

            return OpenAIClient(
                cfg.base_url or OPENROUTER_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or OPENROUTER_DEFAULT_MODEL,
                "openrouter",
                {
                    "HTTP-Referer": (
                        "https://github.com/kagent/agent"
                    ),
                    "X-OpenRouter-Title": (
                        "kagent"
                    ),
                },
                gen,
            )


        case "deepseek":

            if not cfg.api_key:
                raise ValueError(
                    "deepseek backend requires api_key or DEEPSEEK_API_KEY"
                )

            return OpenAIClient(
                cfg.base_url or DEEPSEEK_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or DEEPSEEK_DEFAULT_MODEL,
                "deepseek",
                {},
                gen,
            )


        # Gemini và Anthropic dùng bộ tiếp nhận giao thức riêng, không mã hóa như Chat Completions.
        case "gemini":

            if not cfg.api_key:
                raise ValueError(
                    "gemini backend requires api_key or GEMINI_API_KEY"
                )

            return GeminiClient(
                cfg.base_url or GEMINI_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or GEMINI_DEFAULT_MODEL,
                {
                    **gen,
                    "thinkingBudget": (
                        cfg.gemini_thinking_budget
                    ),
                },
            )


        case "anthropic":

            if not cfg.api_key:
                raise ValueError(
                    "anthropic backend requires api_key or ANTHROPIC_API_KEY"
                )

            return AnthropicClient(
                cfg.base_url or ANTHROPIC_DEFAULT_BASE_URL,
                cfg.api_key,
                cfg.model or ANTHROPIC_DEFAULT_MODEL,
                gen,
            )


        case _:

            raise ValueError(
                f"unknown backend: {backend!r}"
            )
