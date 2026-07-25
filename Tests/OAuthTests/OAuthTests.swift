import Foundation
import GermConvenience
import HTTPTypes
import Testing

@testable import OAuth4Swift

@Suite("Pushed authorization response")
struct PushedAuthorizationResponseTests {
	@Test("Accepts an HTTP 200 response")
	func acceptsOKResponse() throws {
		let response = try OAuth.processPushedAuthorizationResponse(
			response: parResponse(status: .ok)
		)

		#expect(response.requestURI == "urn:example:request")
		#expect(response.expiresIn == 90)
	}

	@Test("Accepts an HTTP 201 response")
	func acceptsCreatedResponse() throws {
		let response = try OAuth.processPushedAuthorizationResponse(
			response: parResponse(status: .created)
		)

		#expect(response.requestURI == "urn:example:request")
		#expect(response.expiresIn == 90)
	}

	@Test("Rejects other successful status codes")
	func rejectsOtherSuccessfulStatus() {
		#expect(throws: DecodingError.self) {
			try OAuth.processPushedAuthorizationResponse(
				response: parResponse(status: .accepted)
			)
		}
	}

	@Test("Throws a structured OAuth error response")
	func throwsOAuthError() {
		let response = HTTPDataResponse(
			data: Data(#"{"error":"invalid_request"}"#.utf8),
			response: .init(status: .badRequest)
		)

		do {
			_ = try OAuth.processPushedAuthorizationResponse(response: response)
			Issue.record("Expected the OAuth error response to throw")
		} catch OAuth.Errors.oauthError(let errorResponse, let status) {
			#expect(errorResponse.error == "invalid_request")
			#expect(status == .badRequest)
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	private func parResponse(status: HTTPResponse.Status) -> HTTPDataResponse {
		HTTPDataResponse(
			data: Data(
				#"{"request_uri":"urn:example:request","expires_in":90}"#.utf8
			),
			response: .init(status: status)
		)
	}
}
