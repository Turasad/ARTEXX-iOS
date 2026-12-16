
import Foundation

struct LLMConfig: Codable, Equatable {
    enum Provider: String, Codable, CaseIterable {
        case openai = "openai"
        case anthropic = "anthropic"

        var label: String {
            self == .openai ? "OpenAI兼容" : "Anthropic"
        }
    }

    var provider: Provider = .openai
    var baseURL: String = "https://api.deepseek.com/v1"
    var apiKey: String = ""
    var model: String = "deepseek-chat"
    var temperature: Double = 0.3
    var maxTokens: Int = 4096

    static let key = "artex.llm.config"

    static func load() -> LLMConfig {
        guard
            let data = UserDefaults.standard.data(forKey: key),
            let config = try? JSONDecoder().decode(LLMConfig.self, from: data)
        else {
            return LLMConfig()
        }

        return config
    }

    func save() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        UserDefaults.standard.set(data, forKey: Self.key)
    }

    var ready: Bool {
        !apiKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !baseURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

enum LLMError: LocalizedError {
    case notConfigured
    case http(Int, String)
    case decode(String)

    var errorDescription: String? {
        switch self {
        case .notConfigured:
            return "未配置模型，请到「模型」页填写 API Key"
        case .http(let code, let message):
            return "模型返回 HTTP \(code)：\(message)"
        case .decode(let message):
            return "响应解析失败：\(message)"
        }
    }
}

struct LLMMessage {
    var role: String
    var content: String
    var toolCallId: String?
    var toolCalls: [ToolCall]

    init(
        role: String,
        content: String,
        toolCallId: String? = nil,
        toolCalls: [ToolCall] = []
    ) {
        self.role = role
        self.content = content
        self.toolCallId = toolCallId
        self.toolCalls = toolCalls
    }
}

struct ToolCall {
    var id: String
    var name: String
    var arguments: String
}

struct LLMReply {
    var content: String
    var toolCalls: [ToolCall]
}

final class LLMClient {
    static let shared = LLMClient()

    var config = LLMConfig.load()

    private init() {}

    func update(_ newConfig: LLMConfig) {
        config = newConfig
        newConfig.save()
    }

    func complete(
        messages: [LLMMessage],
        tools: [[String: Any]]
    ) async throws -> LLMReply {
        guard config.ready else {
            throw LLMError.notConfigured
        }

        switch config.provider {
        case .openai:
            return try await openai(messages, tools: tools)

        case .anthropic:
            return try await anthropic(messages, tools: tools)
        }
    }

    // MARK: - URL

    private func endpoint(
        baseURL: String,
        suffix: String
    ) throws -> URL {
        var value = baseURL.trimmingCharacters(
            in: .whitespacesAndNewlines
        )

        while value.hasSuffix("/") {
            value.removeLast()
        }

        if value.hasSuffix(suffix) {
            // URL already contains the endpoint.
        } else if suffix == "/v1/messages" && value.hasSuffix("/v1") {
            value += "/messages"
        } else {
            value += suffix
        }

        guard let url = URL(string: value) else {
            throw LLMError.decode("API URL 无效：\(value)")
        }

        return url
    }

    private func responseText(_ data: Data) -> String {
        String(data: data, encoding: .utf8) ?? "无法读取服务器响应"
    }

    // MARK: - OpenAI compatible

    private func openai(
        _ messages: [LLMMessage],
        tools: [[String: Any]]
    ) async throws -> LLMReply {
        let url = try endpoint(
            baseURL: config.baseURL,
            suffix: "/chat/completions"
        )

        var serializedMessages: [[String: Any]] = []

        for message in messages {
            var item: [String: Any] = [
                "role": message.role,
                "content": message.content
            ]

            if let toolCallId = message.toolCallId {
                item["tool_call_id"] = toolCallId
            }

            if message.role == "assistant",
               !message.toolCalls.isEmpty {
                item["tool_calls"] = message.toolCalls.map { call in
                    [
                        "id": call.id,
                        "type": "function",
                        "function": [
                            "name": call.name,
                            "arguments": call.arguments
                        ]
                    ] as [String: Any]
                }
            }

            serializedMessages.append(item)
        }

        var body: [String: Any] = [
            "model": config.model,
            "messages": serializedMessages,
            "temperature": config.temperature,
            "max_tokens": config.maxTokens
        ]

        if !tools.isEmpty {
            body["tools"] = tools
            body["tool_choice"] = "auto"
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 180
        request.setValue(
            "application/json",
            forHTTPHeaderField: "Content-Type"
        )
        request.setValue(
            "Bearer \(config.apiKey)",
            forHTTPHeaderField: "Authorization"
        )

        request.httpBody = try JSONSerialization.data(
            withJSONObject: body,
            options: [.fragmentsAllowed]
        )

        let (data, response) = try await URLSession.shared.data(
            for: request
        )

        guard let http = response as? HTTPURLResponse else {
            throw LLMError.decode("服务器没有返回 HTTP 响应")
        }

        guard (200..<300).contains(http.statusCode) else {
            throw LLMError.http(
                http.statusCode,
                String(responseText(data).prefix(500))
            )
        }

        guard
            let object = try? JSONSerialization.jsonObject(with: data)
                as? [String: Any],
            let choices = object["choices"] as? [[String: Any]],
            let first = choices.first,
            let message = first["message"] as? [String: Any]
        else {
            throw LLMError.decode("OpenAI 响应结构不正确")
        }

        let content = message["content"] as? String ?? ""
        var calls: [ToolCall] = []

        if let toolCalls = message["tool_calls"] as? [[String: Any]] {
            for item in toolCalls {
                guard
                    let id = item["id"] as? String,
                    let function = item["function"] as? [String: Any],
                    let name = function["name"] as? String,
                    let arguments = function["arguments"] as? String
                else {
                    throw LLMError.decode("tool_calls 数据格式错误")
                }

                guard
                    let argumentData = arguments.data(using: .utf8),
                    let parsed = try? JSONSerialization.jsonObject(
                        with: argumentData
                    ) as? [String: Any]
                else {
                    throw LLMError.decode(
                        "工具 \(name) 返回了无效 JSON 参数"
                    )
                }

                _ = parsed

                calls.append(
                    ToolCall(
                        id: id,
                        name: name,
                        arguments: arguments
                    )
                )
            }
        }

        return LLMReply(
            content: content,
            toolCalls: calls
        )
    }

    // MARK: - Anthropic

    private func anthropic(
        _ messages: [LLMMessage],
        tools: [[String: Any]]
    ) async throws -> LLMReply {
        let url = try endpoint(
            baseURL: config.baseURL,
            suffix: "/v1/messages"
        )

        let system = messages.first {
            $0.role == "system"
        }?.content ?? ""

        var serializedMessages: [[String: Any]] = []

        for message in messages where message.role != "system" {
            var role = "user"
            var contentBlocks: [[String: Any]] = []

            if message.role == "assistant" {
                role = "assistant"

                if !message.content.isEmpty {
                    contentBlocks.append([
                        "type": "text",
                        "text": message.content
                    ])
                }

                for call in message.toolCalls {
                    guard
                        let data = call.arguments.data(using: .utf8),
                        let input = try? JSONSerialization.jsonObject(
                            with: data
                        ) as? [String: Any]
                    else {
                        throw LLMError.decode(
                            "Anthropic 工具参数 JSON 无效"
                        )
                    }

                    contentBlocks.append([
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": input
                    ])
                }
            } else if message.role == "tool" {
                role = "user"

                guard let toolCallId = message.toolCallId else {
                    throw LLMError.decode(
                        "Anthropic 工具结果缺少 tool_use_id"
                    )
                }

                contentBlocks.append([
                    "type": "tool_result",
                    "tool_use_id": toolCallId,
                    "content": message.content
                ])
            } else {
                contentBlocks.append([
                    "type": "text",
                    "text": message.content
                ])
            }

            if contentBlocks.isEmpty {
                contentBlocks.append([
                    "type": "text",
                    "text": message.content
                ])
            }

            // Anthropic 不允许相邻的同角色消息保持分离。
            if let lastIndex = serializedMessages.indices.last,
               serializedMessages[lastIndex]["role"] as? String == role {
                var previous = serializedMessages[lastIndex]["content"]
                    as? [[String: Any]] ?? []

                previous.append(contentsOf: contentBlocks)
                serializedMessages[lastIndex]["content"] = previous
            } else {
                serializedMessages.append([
                    "role": role,
                    "content": contentBlocks
                ])
            }
        }

        var body: [String: Any] = [
            "model": config.model,
            "max_tokens": config.maxTokens,
            "messages": serializedMessages
        ]

        if !system.isEmpty {
            body["system"] = system
        }

        if !tools.isEmpty {
            body["tools"] = tools.map { item -> [String: Any] in
                let function = item["function"] as? [String: Any] ?? [:]

                return [
                    "name": function["name"] as? String ?? "",
                    "description": function["description"] as? String ?? "",
                    "input_schema": function["parameters"] as? [String: Any]
                        ?? ["type": "object"]
                ]
            }
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 180
        request.setValue(
            "application/json",
            forHTTPHeaderField: "Content-Type"
        )
        request.setValue(
            config.apiKey,
            forHTTPHeaderField: "x-api-key"
        )
        request.setValue(
            "2023-06-01",
            forHTTPHeaderField: "anthropic-version"
        )

        request.httpBody = try JSONSerialization.data(
            withJSONObject: body,
            options: [.fragmentsAllowed]
        )

        let (data, response) = try await URLSession.shared.data(
            for: request
        )

        guard let http = response as? HTTPURLResponse else {
            throw LLMError.decode("服务器没有返回 HTTP 响应")
        }

        guard (200..<300).contains(http.statusCode) else {
            throw LLMError.http(
                http.statusCode,
                String(responseText(data).prefix(500))
            )
        }

        guard
            let object = try? JSONSerialization.jsonObject(with: data)
                as? [String: Any],
            let blocks = object["content"] as? [[String: Any]]
        else {
            throw LLMError.decode("Anthropic 响应结构不正确")
        }

        var text = ""
        var calls: [ToolCall] = []

        for block in blocks {
            let type = block["type"] as? String ?? ""

            if type == "text" {
                text += block["text"] as? String ?? ""
            }

            if type == "tool_use" {
                guard
                    let id = block["id"] as? String,
                    let name = block["name"] as? String,
                    let input = block["input"] as? [String: Any]
                else {
                    throw LLMError.decode(
                        "Anthropic tool_use 数据格式错误"
                    )
                }

                let argumentData = try JSONSerialization.data(
                    withJSONObject: input
                )

                guard let arguments = String(
                    data: argumentData,
                    encoding: .utf8
                ) else {
                    throw LLMError.decode(
                        "无法读取 Anthropic 工具参数"
                    )
                }

                calls.append(
                    ToolCall(
                        id: id,
                        name: name,
                        arguments: arguments
                    )
                )
            }
        }

        return LLMReply(
            content: text,
            toolCalls: calls
        )
    }
}
