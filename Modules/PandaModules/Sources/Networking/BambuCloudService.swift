import Foundation
import Security

/// Region used by Bambu Cloud. The global endpoint serves Europe and North America.
public enum BambuCloudRegion: String, CaseIterable, Codable, Identifiable, Sendable {
    case global

    public var id: String { rawValue }
    public var displayName: String { "Global (Europe / America)" }

    fileprivate var apiBaseURL: URL {
        URL(string: "https://api.bambulab.com/v1")!
    }
}

public struct BambuCloudSession: Codable, Sendable {
    public let email: String
    public let username: String?
    public let token: String
    public let region: BambuCloudRegion

    /// The Cloud MQTT broker authenticates with the account id from the JWT.
    public var cloudUserID: String? {
        let encodedPayload = token.split(separator: ".").dropFirst().first
        guard let encodedPayload else { return nil }
        var base64 = String(encodedPayload).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        guard let data = Data(base64Encoded: base64),
              let values = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        for key in ["uid", "userId", "user_id", "sub", "username"] {
            if let value = values[key] as? String, !value.isEmpty { return value }
            if let value = values[key] as? NSNumber { return value.stringValue }
        }
        return nil
    }
}

public struct BambuCloudPrinter: Identifiable, Codable, Sendable {
    public let id: String
    public let name: String
    public let model: String
    public let productName: String
    public let isOnline: Bool

    enum CodingKeys: String, CodingKey {
        case id = "dev_id"
        case name
        case model = "dev_model_name"
        case productName = "dev_product_name"
        case isOnline = "online"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(String.self, forKey: .id)
        name = try values.decodeIfPresent(String.self, forKey: .name) ?? "Bambu printer"
        model = try values.decodeIfPresent(String.self, forKey: .model) ?? "Unknown"
        productName = try values.decodeIfPresent(String.self, forKey: .productName) ?? model
        isOnline = try values.decodeIfPresent(Bool.self, forKey: .isOnline) ?? false
    }
}

public enum BambuCloudLoginResult: Sendable {
    case authenticated(BambuCloudSession)
    case verificationCodeRequired
    case twoFactorCodeRequired
}

public enum BambuCloudError: LocalizedError, Sendable {
    case invalidCredentials
    case verificationCodeInvalid
    case twoFactorCodeInvalid
    case unexpectedResponse
    case server(String)

    public var errorDescription: String? {
        switch self {
        case .invalidCredentials: "Login failed. Check your email address and password."
        case .verificationCodeInvalid: "The verification code is invalid or has expired."
        case .twoFactorCodeInvalid: "The two-factor code is invalid or has expired."
        case .unexpectedResponse: "Bambu Cloud returned an unexpected response."
        case let .server(message): message
        }
    }
}

/// Small, read-only Bambu Cloud client. It deliberately exposes no print-control APIs.
public actor BambuCloudService {
    private let urlSession: URLSession
    private var pendingEmail = ""
    private var pendingTwoFactorKey: String?
    private var pendingRegion: BambuCloudRegion = .global

    public init(urlSession: URLSession = .shared) {
        self.urlSession = urlSession
    }

    public func login(
        email: String,
        password: String,
        region: BambuCloudRegion = .global
    ) async throws -> BambuCloudLoginResult {
        pendingEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        pendingRegion = region

        let response = try await postLoginResponse(
            path: "/user-service/user/login",
            body: LoginRequest(account: pendingEmail, password: password),
            region: region
        )

        if let token = response.accessToken, !token.isEmpty {
            return .authenticated(makeSession(email: pendingEmail, token: token, region: region))
        }

        switch response.loginType {
        case "verifyCode":
            return .verificationCodeRequired
        case "tfa":
            pendingTwoFactorKey = response.tfaKey
            return .twoFactorCodeRequired
        default:
            throw BambuCloudError.invalidCredentials
        }
    }

    public func requestVerificationCode() async throws {
        guard !pendingEmail.isEmpty else { throw BambuCloudError.unexpectedResponse }
        _ = try await postObject(
            path: "/user-service/user/sendemail/code",
            body: VerificationCodeRequest(email: pendingEmail, type: "codeLogin"),
            region: pendingRegion
        )
    }

    public func completeVerificationCode(_ code: String) async throws -> BambuCloudSession {
        let response = try await postLoginResponse(
            path: "/user-service/user/login",
            body: VerificationLoginRequest(account: pendingEmail, code: code),
            region: pendingRegion
        )
        guard let token = response.accessToken, !token.isEmpty else {
            throw BambuCloudError.verificationCodeInvalid
        }
        return makeSession(email: pendingEmail, token: token, region: pendingRegion)
    }

    /// Bambu's 2FA web endpoint also needs a CSRF cookie. The view uses this result to
    /// guide the user to the browser fallback if the server changes that flow.
    public func completeTwoFactorCode(_: String) async throws -> BambuCloudSession {
        guard pendingTwoFactorKey != nil else { throw BambuCloudError.unexpectedResponse }
        throw BambuCloudError.server("Two-factor confirmation needs the current Bambu web flow. It will be added after the password and email-code flow is verified.")
    }

    public func boundPrinters(for session: BambuCloudSession) async throws -> [BambuCloudPrinter] {
        var request = URLRequest(url: session.region.apiBaseURL.appending(path: "iot-service/api/user/bind"))
        request.httpMethod = "GET"
        request.setValue("Bearer \(session.token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("PandaBeFree/0.2 Cloud Beta", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await urlSession.data(for: request)
        try validate(response: response, data: data)
        return try JSONDecoder().decode(BoundPrintersResponse.self, from: data).devices
    }

    private func makeSession(email: String, token: String, region: BambuCloudRegion) -> BambuCloudSession {
        let payload = token.split(separator: ".").dropFirst().first
        let username = payload.flatMap { part -> String? in
            var base64 = String(part).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
            guard let data = Data(base64Encoded: base64),
                  let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { return nil }
            return object["username"] as? String
        }
        return BambuCloudSession(email: email, username: username, token: token, region: region)
    }

    private func postLoginResponse<Body: Encodable>(
        path: String,
        body: Body,
        region: BambuCloudRegion
    ) async throws -> LoginResponse {
        try LoginResponse(object: await postObject(path: path, body: body, region: region))
    }

    /// Bambu returns a few slightly different response shapes depending on account
    /// state and region. Parsing the small set of fields we need manually keeps a
    /// harmless extra field or a `data` wrapper from blocking email verification.
    private func postObject<Body: Encodable>(
        path: String,
        body: Body,
        region: BambuCloudRegion
    ) async throws -> [String: Any] {
        var request = URLRequest(url: region.apiBaseURL.appending(path: path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("PandaBeFree/0.2 Cloud Beta", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONEncoder().encode(body)

        let (data, response) = try await urlSession.data(for: request)
        try validate(response: response, data: data)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw BambuCloudError.unexpectedResponse
        }
        return object
    }

    private func validate(response: URLResponse, data: Data) throws {
        guard let httpResponse = response as? HTTPURLResponse else { throw BambuCloudError.unexpectedResponse }
        guard (200 ..< 300).contains(httpResponse.statusCode) else {
            if httpResponse.statusCode == 401 { throw BambuCloudError.invalidCredentials }
            let body = String(data: data, encoding: .utf8) ?? ""
            throw BambuCloudError.server("Bambu Cloud returned HTTP \(httpResponse.statusCode). \(body.prefix(160))")
        }
    }
}

public enum BambuCloudSessionStore {
    private static let service = "com.pandabefree.cloud"
    private static let account = "bambu-cloud-session"

    public static func save(_ session: BambuCloudSession) throws {
        let data = try JSONEncoder().encode(session)
        let query = makeQuery()
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query.merging([kSecValueData as String: data]) { _, new in new } as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status) }
    }

    public static func load() throws -> BambuCloudSession? {
        var result: CFTypeRef?
        let query = makeQuery()
        let status = SecItemCopyMatching(query.merging([kSecReturnData as String: true]) { _, new in new } as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw KeychainError(status) }
        return try JSONDecoder().decode(BambuCloudSession.self, from: data)
    }

    public static func clear() throws {
        let status = SecItemDelete(makeQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status) }
    }

    /// A factory, rather than a shared dictionary, keeps Swift 6's strict
    /// concurrency checking happy: `[String: Any]` is not Sendable.
    private static func makeQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
    }

    private struct KeychainError: LocalizedError {
        let status: OSStatus
        init(_ status: OSStatus) { self.status = status }
        var errorDescription: String? { "Could not save the secure cloud session (Keychain status \(status))." }
    }
}

private struct LoginRequest: Encodable { let account: String; let password: String; let apiError = "" }
private struct VerificationCodeRequest: Encodable { let email: String; let type: String }
private struct VerificationLoginRequest: Encodable { let account: String; let code: String }
private struct LoginResponse {
    let accessToken: String?
    let loginType: String?
    let tfaKey: String?

    init(object: [String: Any]) throws {
        let values = object["data"] as? [String: Any] ?? object
        accessToken = values["accessToken"] as? String
        loginType = values["loginType"] as? String
        tfaKey = values["tfaKey"] as? String

        // A non-JSON error is handled above. For JSON errors retain Bambu's
        // message instead of surfacing an opaque Foundation decoding error.
        if accessToken == nil, loginType == nil,
           let message = values["message"] as? String,
           !message.isEmpty, message.lowercased() != "success" {
            throw BambuCloudError.server(message)
        }
    }
}
private struct BoundPrintersResponse: Decodable { let devices: [BambuCloudPrinter] }
