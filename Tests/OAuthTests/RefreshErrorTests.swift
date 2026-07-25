import Foundation
import GermConvenience
import HTTPTypes
import Testing

@testable import OAuth4Swift

@Suite("Refresh error handling")
struct RefreshErrorTests {
	@Test("Updates authorized scopes from a refresh response")
	func refreshUpdatesAuthorizedScopes() async throws {
		let session = try TestSession(
			response: .token(scope: "atproto transition:chat.bsky"),
			authorizedScopes: ["atproto"],
			grantScopes: ["atproto", "transition:chat.bsky"]
		)

		let task = try #require(try await session.refresh())
		_ = try await task.value

		#expect(
			await session.authorizedScopes()
				== ["atproto", "transition:chat.bsky"]
		)
	}

	@Test("Preserves authorized scopes when a refresh response omits scope")
	func refreshPreservesAuthorizedScopes() async throws {
		let session = try TestSession(
			response: .token(),
			authorizedScopes: ["atproto", "transition:chat.bsky"]
		)

		let task = try #require(try await session.refresh())
		_ = try await task.value

		#expect(
			await session.authorizedScopes()
				== ["atproto", "transition:chat.bsky"]
		)
	}

	@Test("Preserves the session for a 503 server error")
	func serverError() async throws {
		let session = try TestSession(
			response: .oauthError(
				"server_error",
				status: .serviceUnavailable
			)
		)

		await expectPropagatedOAuthError(
			from: session,
			error: "server_error",
			status: .serviceUnavailable
		)
	}

	@Test("Preserves the session for temporarily unavailable")
	func temporarilyUnavailable() async throws {
		let session = try TestSession(
			response: .oauthError(
				"temporarily_unavailable",
				status: .badRequest
			)
		)

		await expectPropagatedOAuthError(
			from: session,
			error: "temporarily_unavailable",
			status: .badRequest
		)
	}

	@Test("Preserves the session for a persistent nonce error")
	func persistentNonceError() async throws {
		let session = try TestSession(
			response: .oauthError(
				"use_dpop_nonce",
				status: .badRequest
			)
		)

		await expectPropagatedOAuthError(
			from: session,
			error: "use_dpop_nonce",
			status: .badRequest
		)
	}

	@Test("Terminates the session for a 400 invalid grant")
	func invalidGrant() async throws {
		let session = try TestSession(
			response: .oauthError(
				"invalid_grant",
				status: .badRequest
			)
		)

		do {
			let task = try #require(try await session.refresh())
			_ = try await task.value
			Issue.record("Expected the session to terminate")
		} catch TestSessionError.terminated {
			// Expected: nil from the refresh closure terminates the session.
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	@Test("Preserves the session for a 503 invalid grant")
	func invalidGrantFromServerError() async throws {
		let session = try TestSession(
			response: .oauthError(
				"invalid_grant",
				status: .serviceUnavailable
			)
		)

		await expectPropagatedOAuthError(
			from: session,
			error: "invalid_grant",
			status: .serviceUnavailable
		)
	}

	@Test("Preserves the session when validation is inconclusive")
	func validationThrows() async throws {
		let session = try TestSession(
			response: .token(),
			validationBehavior: .unavailable
		)

		do {
			let task = try #require(try await session.refresh())
			_ = try await task.value
			Issue.record("Expected the validation error to propagate")
		} catch ValidationTestError.unavailable {
			// Expected: an inconclusive validation preserves the session.
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	@Test("Terminates the session when validation returns false")
	func validationReturnsFalse() async throws {
		let session = try TestSession(
			response: .token(),
			validationBehavior: .invalid
		)

		do {
			let task = try #require(try await session.refresh())
			_ = try await task.value
			Issue.record("Expected the session to terminate")
		} catch TestSessionError.terminated {
			// Expected: a definitively invalid token terminates the session.
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	@Test("Preserves the session for a 502 HTML response")
	func htmlResponse() async throws {
		let session = try TestSession(
			response: .raw(
				Data("<html><body>Bad Gateway</body></html>".utf8),
				status: .badGateway
			)
		)

		await expectPropagatedDecodingError(from: session)
	}

	@Test("Preserves the session for an empty 502 response")
	func emptyResponse() async throws {
		let session = try TestSession(
			response: .raw(Data(), status: .badGateway)
		)

		await expectPropagatedDecodingError(from: session)
	}

	@Test("Throws a structured OAuth error after a failed authenticated retry")
	func authenticatedRetryOAuthError() async throws {
		let session = try TestSession(
			response: .oauthError(
				"invalid_token",
				status: .unauthorized,
				wwwAuthenticate: #"Bearer error="invalid_token""#
			),
			subsequentResponses: [
				.token(),
				.oauthError("use_dpop_nonce", status: .unauthorized),
			]
		)
		let request = try BundledHTTPRequest(
			url: #require(URL(string: "https://resource.example.com/data"))
		)

		do {
			_ = try await session.authResponse(for: request)
			Issue.record("Expected the authenticated response to throw")
		} catch OAuth.Errors.oauthError(let errorResponse, let status) {
			#expect(errorResponse.error == "use_dpop_nonce")
			#expect(status == .unauthorized)
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	@Test(
		"Refreshes for an invalid token challenge",
		arguments: ["Bearer", "DPoP"]
	)
	func invalidTokenChallenge(scheme: String) async throws {
		let body = Data("authenticated".utf8)
		let session = try TestSession(
			response: .oauthError(
				"invalid_token",
				status: .unauthorized,
				wwwAuthenticate: #"\#(scheme) error="invalid_token""#
			),
			subsequentResponses: [
				.token(),
				.raw(body, status: .ok),
			]
		)
		let request = try BundledHTTPRequest(
			url: #require(URL(string: "https://resource.example.com/data"))
		)

		let response = try await session.authResponse(for: request)

		#expect(response.response.status == .ok)
		#expect(response.data == body)
	}

	@Test("Does not refresh a 401 without an authentication challenge")
	func unauthorizedWithoutChallenge() async throws {
		let session = try TestSession(
			response: .oauthError("invalid_token", status: .unauthorized)
		)

		await expectAuthenticatedOAuthError(
			from: session,
			error: "invalid_token"
		)
	}

	@Test("Does not refresh for an insufficient scope challenge")
	func insufficientScopeChallenge() async throws {
		let session = try TestSession(
			response: .oauthError(
				"insufficient_scope",
				status: .unauthorized,
				wwwAuthenticate: #"Bearer error="insufficient_scope""#
			)
		)

		await expectAuthenticatedOAuthError(
			from: session,
			error: "insufficient_scope"
		)
	}

	@Test("Falls back to the raw HTTP error for a non-JSON response")
	func authenticatedResponseHTMLFallback() async throws {
		let body = Data("<html><body>Bad Gateway</body></html>".utf8)
		let session = try TestSession(
			response: .raw(body, status: .badGateway)
		)
		let request = try BundledHTTPRequest(
			url: #require(URL(string: "https://resource.example.com/data"))
		)

		do {
			_ = try await session.authResponse(for: request)
			Issue.record("Expected the authenticated response to throw")
		} catch OAuth.Errors.httpResponse(let response) {
			#expect(response.response.status == .badGateway)
			#expect(response.data == body)
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	private func expectPropagatedOAuthError(
		from session: TestSession,
		error expectedError: String,
		status expectedStatus: HTTPResponse.Status
	) async {
		do {
			let task = try #require(try await session.refresh())
			_ = try await task.value
			Issue.record("Expected the OAuth error to propagate")
		} catch OAuth.Errors.oauthError(let errorResponse, let status) {
			#expect(errorResponse.error == expectedError)
			#expect(status == expectedStatus)
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	private func expectPropagatedDecodingError(from session: TestSession) async {
		do {
			let task = try #require(try await session.refresh())
			_ = try await task.value
			Issue.record("Expected the decoding error to propagate")
		} catch is DecodingError {
			// Expected: a malformed response does not terminate the session.
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	private func expectAuthenticatedOAuthError(
		from session: TestSession,
		error expectedError: String
	) async {
		do {
			let request = try BundledHTTPRequest(
				url: #require(URL(string: "https://resource.example.com/data"))
			)
			_ = try await session.authResponse(for: request)
			Issue.record("Expected the authenticated response to throw")
		} catch OAuth.Errors.oauthError(let errorResponse, let status) {
			#expect(errorResponse.error == expectedError)
			#expect(status == .unauthorized)
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}
}

private enum TestSessionError: Error {
	case missingResponse
	case terminated
}

private actor ResponseSequenceFetcher: HTTPFetcher {
	var responses: [HTTPDataResponse]

	init(responses: [HTTPDataResponse]) {
		self.responses = responses
	}

	func data(for request: BundledHTTPRequest) async throws -> HTTPDataResponse {
		guard !responses.isEmpty else {
			throw TestSessionError.missingResponse
		}
		return responses.removeFirst()
	}
}

private enum ValidationTestError: Error {
	case unavailable
}

private enum ValidationBehavior: Sendable {
	case valid
	case invalid
	case unavailable
}

private struct TestRefreshOptions: OAuth.TokenRefreshOptions {
	let behavior: ValidationBehavior

	func validate(
		tokenResponse: TokenEndpointResponse,
		authServerMetadata: AuthServerMetadata,
		previousState: OAuth.SessionState.Snapshot
	) async throws -> Bool {
		switch behavior {
		case .valid:
			true
		case .invalid:
			false
		case .unavailable:
			throw ValidationTestError.unavailable
		}
	}
}

private enum TestRefreshResponse: Sendable {
	case oauthError(
		String,
		status: HTTPResponse.Status,
		wwwAuthenticate: String? = nil
	)
	case raw(Data, status: HTTPResponse.Status)
	case token(scope: String? = nil)

	var response: HTTPDataResponse {
		switch self {
		case .oauthError(let error, let status, let wwwAuthenticate):
			var response = HTTPResponse(status: status)
			response.headerFields[.wwwAuthenticate] = wwwAuthenticate
			return .init(
				data: Data(#"{"error":"\#(error)"}"#.utf8),
				response: response
			)
		case .raw(let data, let status):
			return .init(
				data: data,
				response: .init(status: status)
			)
		case .token(let scope):
			let scopeField = scope.map { ",\"scope\":\"\($0)\"" } ?? ""
			return .init(
				data: Data(
					"{\"access_token\":\"new-access-token\",\"refresh_token\":\"new-refresh-token\",\"token_type\":\"Bearer\"\(scopeField)}"
						.utf8
				),
				response: .init(status: .ok)
			)
		}
	}
}

private actor TestSession: OAuth.SessionCapabilities {
	nonisolated let clientId = "test-client"
	nonisolated let tokenEndpointAuthMethod = OAuth.ClientAuth.TokenEndpointMethods.none
	nonisolated let authFetcher: any HTTPFetcher

	let metadata: AuthServerMetadata
	let tokenRefreshOptions: any OAuth.TokenRefreshOptions
	var state: OAuth.SessionState

	init(
		response: TestRefreshResponse,
		subsequentResponses: [TestRefreshResponse] = [],
		validationBehavior: ValidationBehavior = .valid,
		authorizedScopes: [String] = [],
		grantScopes: [String]? = nil
	) throws {
		metadata = try JSONDecoder().decode(
			AuthServerMetadata.self,
			from: Data(
				#"{"issuer":"https://issuer.example.com","authorization_endpoint":"https://issuer.example.com/authorize","token_endpoint":"https://issuer.example.com/token"}"#
					.utf8
			)
		)
		authFetcher = ResponseSequenceFetcher(
			responses: ([response] + subsequentResponses).map { $0.response }
		)
		tokenRefreshOptions = TestRefreshOptions(behavior: validationBehavior)
		state = .init(
			clientId: clientId,
			issuingServer: metadata.issuer,
			dPoPState: nil,
			grantScopes: grantScopes ?? authorizedScopes,
			tokenState: .mock(
				refreshToken: .mock(value: "refresh-token"),
				scopes: authorizedScopes
			)
		)
	}

	func authorizedScopes() -> [String] {
		state.tokenState.authorizedScopes
	}

	var authServerMetadata: AuthServerMetadata {
		get async throws { metadata }
	}

	var authToken: OAuth.AccessToken {
		get async throws { state.tokenState.accessToken }
	}

	nonisolated func authenticate(
		inputs: OAuth.ClientAuth.Inputs
	) async throws -> (FormParameters, HTTPFields) {
		var parameters = inputs.parameters
		parameters["client_id"] = [clientId]
		return (parameters, inputs.headers)
	}

	func startRefresh(
		continueCondition: (OAuth.RefreshToken?) -> Bool,
		refreshClosure:
			@escaping (
				OAuth.SessionState.Snapshot,
				OAuth.RefreshToken
			) async throws -> OAuth.SessionState.TokenState?
	) -> Task<OAuth.AccessToken, Error>? {
		guard
			let refreshToken = state.tokenState.refreshToken,
			continueCondition(refreshToken)
		else {
			return nil
		}

		let snapshot = state.snapshot
		return Task {
			guard let tokenState = try await refreshClosure(snapshot, refreshToken)
			else {
				throw TestSessionError.terminated
			}
			state.updated(tokenState: tokenState)
			return tokenState.accessToken
		}
	}
}
