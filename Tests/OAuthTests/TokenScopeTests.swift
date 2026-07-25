import Foundation
import GermConvenience
import HTTPTypes
import Testing

@testable import OAuth4Swift

@Suite("Authorized token scopes")
struct TokenScopeTests {
	@Test("Publishes scopes from the initial token response")
	func initialTokenResponse() async throws {
		let metadata = try authServerMetadata()
		let authorizer = TestAuthorizer(metadata: metadata)
		let response = HTTPDataResponse(
			data: Data(
				#"{"access_token":"access-token","token_type":"Bearer","scope":"atproto transition:chat.bsky"}"#
					.utf8
			),
			response: .init(status: .ok)
		)

		let (tokenState, _) =
			try await authorizer
			.processAuthorizationCodeOAuth2Response(
				authServerMetadata: metadata,
				scopes: ["atproto", "transition:chat.bsky"],
				response: response,
				tokenRequestOptions: TestTokenAuthorizeOptions()
			)

		#expect(
			tokenState.authorizedScopes
				== ["atproto", "transition:chat.bsky"]
		)
	}

	@Test("Restores authorized scopes from a legacy archive")
	func legacyArchive() throws {
		let data = Data(
			#"{"clientId":"test-client","issuingServer":"https://issuer.example.com","grantScopes":["atproto"],"tokenState":{"accessToken":{"value":"access-token"},"scopes":["atproto"]}}"#
				.utf8
		)

		let archive = try JSONDecoder().decode(
			OAuth.SessionState.Archive.self,
			from: data
		)
		let state = try OAuth.SessionState(
			archive: archive,
			dpopDecoder: nil
		)

		#expect(state.tokenState.authorizedScopes == ["atproto"])
	}

	private func authServerMetadata() throws -> AuthServerMetadata {
		try JSONDecoder().decode(
			AuthServerMetadata.self,
			from: Data(
				#"{"issuer":"https://issuer.example.com","authorization_endpoint":"https://issuer.example.com/authorize","token_endpoint":"https://issuer.example.com/token"}"#
					.utf8
			)
		)
	}
}

private struct TestTokenAuthorizeOptions: OAuth.TokenAuthorizeOptions {
	func validate(
		tokenResponse: TokenEndpointResponse,
		authServerMetadata: AuthServerMetadata
	) async throws {}
}

private struct TestAuthorizer: OAuth.Authorizer {
	let authorizeInputs: OAuth.AuthorizeInputs<TestTokenAuthorizeOptions>
	let authFetcher: any HTTPFetcher = UnusedFetcher()
	let tokenEndpointAuthMethod = OAuth.ClientAuth.TokenEndpointMethods.none

	init(metadata: AuthServerMetadata) {
		authorizeInputs = .init(
			clientInfo: .init(
				clientId: "test-client",
				scopes: ["atproto"],
				redirectURI: URL(string: "test://callback")!
			),
			authServerMetadata: metadata,
			authEndpoint: URL(string: "https://issuer.example.com/authorize")!,
			inputToken: nil,
			additionalParameters: nil,
			userAuthenticator: { _, _ in URL(string: "test://callback")! },
			tokenAuthOptions: TestTokenAuthorizeOptions()
		)
	}

	func authenticate(
		inputs: OAuth.ClientAuth.Inputs
	) async throws -> (FormParameters, HTTPFields) {
		(inputs.parameters, inputs.headers)
	}
}

private struct UnusedFetcher: HTTPFetcher {
	func data(for request: BundledHTTPRequest) async throws -> HTTPDataResponse {
		Issue.record("Unexpected HTTP request")
		return .init(data: Data(), response: .init(status: .internalServerError))
	}
}
