//
//  DPoPSignerTests.swift
//  OAuth
//
//  Created by Mark @ Germ on 3/11/26.
//

import Clocks
import Crypto
import Foundation
import GermConvenience
import HTTPTypes
import Testing

@testable import OAuth4Swift

struct Test {
	let dpopSigner = IsolatedDPopState(
		dpopKey: .generateP256(),
		decoder: { (dataResponse, requestUrl) in
			let nonce = dataResponse.response
				.headerFields[try .dpopNonce.tryUnwrap]
			guard let nonce else {
				return nil
			}

			//henceforth should throw instead of return nil as nonce is expected
			return try .init(
				requestUrl: requestUrl,
				nonce: nonce
			)
		}
	)

	@Test(
		"add DpopProof",
		arguments: [UUID().uuidString, nil],
		[UUID().uuidString, nil]
	)
	func testAddProof(token: String?, nonce: String?) async throws {
		let url = try #require(URL(string: "https://example.com/endpoint"))

		if let nonce {
			await dpopSigner.cache(
				nonce: .init(
					origin: try url.origin,
					nonce: nonce
				)
			)
		}

		let token: OAuth.AccessToken? =
			if let token {
				.mock(value: token)
			} else {
				nil
			}

		let signedRequest = try await dpopSigner.addProof(
			request: .init(url: url),
			token: token
		)

		let dpopHeader = try signedRequest.request
			.headerFields[try .dpop.tryUnwrap]
			.tryUnwrap

		let jwt = try JWT(string: dpopHeader)

		let header = try JSONDecoder().decode(
			JWT.Header.self,
			from: try #require(Data(base64URLEncoded: jwt.header))
		)

		#expect(header.typ == "dpop+jwt")
		#expect(header.alg == "ES256")

		#expect(try header.jwk.verifyP256(jwt: jwt) == true)
	}

	@Test("Returns the response when nonce caching fails")
	func nonceCacheFailure() async throws {
		let url = try #require(URL(string: "https://example.com/endpoint"))
		let expectedResponse = HTTPDataResponse(
			data: Data("<html><body>Bad Gateway</body></html>".utf8),
			response: .init(status: .badGateway)
		)
		let signer = IsolatedDPopState(
			dpopKey: .generateP256(),
			decoder: { _, _ in
				throw NonceCacheTestError.unreadableResponse
			}
		)

		let response = try await signer.authenticated(
			request: .init(url: url),
			token: nil,
			fetcher: FixedResponseFetcher(response: expectedResponse)
		)

		#expect(response.response.status == .badGateway)
		#expect(response.data == expectedResponse.data)
	}

	@Test("Caches a nonce from a successful response")
	func cachesNonce() async throws {
		let url = try #require(URL(string: "https://example.com/endpoint"))
		let nonce = UUID().uuidString
		var httpResponse = HTTPResponse(status: .ok)
		httpResponse.headerFields[try .dpopNonce.tryUnwrap] = nonce
		let signer = IsolatedDPopState(
			dpopKey: .generateP256(),
			decoder: { response, requestUrl in
				guard
					let nonce = response.response.headerFields[
						try .dpopNonce.tryUnwrap
					]
				else {
					return nil
				}
				return try .init(requestUrl: requestUrl, nonce: nonce)
			}
		)

		_ = try await signer.authenticated(
			request: .init(url: url),
			token: nil,
			fetcher: FixedResponseFetcher(
				response: .init(data: Data(), response: httpResponse)
			)
		)

		#expect(await signer.cachedNonce(origin: try url.origin) == nonce)
	}

	@Test("Succeeds after two consecutive nonce challenges")
	func persistentNonceChallengeSucceeds() async throws {
		let url = try #require(URL(string: "https://example.com/token"))
		let finalBody = Data("success".utf8)
		let fetcher = DPoPResponseSequenceFetcher(
			responses: [
				try nonceErrorResponse(nonce: "nonce-1"),
				try nonceErrorResponse(nonce: "nonce-2"),
				.init(
					data: finalBody,
					response: .init(status: .ok)
				),
			]
		)
		let signer = nonceCachingSigner()
		let clock = TestClock()

		let responseTask = Task {
			return try await signer.nonceRetryAuthenticated(
				request: .init(method: .post, url: url, body: Data()),
				token: nil,
				authFetcher: fetcher,
				endpointType: .auth,
				clock: clock
			)
		}
		await waitForSuspension(on: clock)

		await clock.advance(by: .milliseconds(99))
		#expect(await fetcher.requestCount == 1)
		await clock.advance(by: .milliseconds(1))
		#expect(await fetcher.requestCount == 2)
		await waitForSuspension(on: clock)
		await clock.advance(by: .milliseconds(199))
		#expect(await fetcher.requestCount == 2)
		await clock.advance(by: .milliseconds(1))

		let response = try await responseTask.value
		#expect(response.response.status == .ok)
		#expect(response.data == finalBody)
		#expect(await fetcher.requestCount == 3)
		#expect(await signer.cachedNonce(origin: try url.origin) == "nonce-2")
	}

	@Test("Stops after three consecutive nonce challenges")
	func persistentNonceChallengeStops() async throws {
		let url = try #require(URL(string: "https://example.com/token"))
		let fetcher = DPoPResponseSequenceFetcher(
			responses: [
				try nonceErrorResponse(nonce: "nonce-1"),
				try nonceErrorResponse(nonce: "nonce-2"),
				try nonceErrorResponse(nonce: "nonce-3"),
			]
		)
		let signer = nonceCachingSigner()
		let clock = TestClock()

		let responseTask = Task {
			return try await signer.nonceRetryAuthenticated(
				request: .init(method: .post, url: url, body: Data()),
				token: nil,
				authFetcher: fetcher,
				endpointType: .auth,
				clock: clock
			)
		}
		await waitForSuspension(on: clock)
		await clock.advance(by: .milliseconds(100))
		await waitForSuspension(on: clock)
		await clock.advance(by: .milliseconds(200))

		let response = try await responseTask.value
		#expect(await fetcher.requestCount == 3)
		#expect(await signer.cachedNonce(origin: try url.origin) == "nonce-3")
		do {
			_ = try OAuth.processRefreshTokenResponse(response: response)
			Issue.record("Expected the final nonce challenge to throw")
		} catch OAuth.Errors.oauthError(let errorResponse, let status) {
			#expect(errorResponse.error == "use_dpop_nonce")
			#expect(status == .badRequest)
		} catch {
			Issue.record("Unexpected error: \(error)")
		}
	}

	private func waitForSuspension(on clock: TestClock<Swift.Duration>) async {
		while true {
			do {
				try await clock.checkSuspension()
			} catch is SuspensionError {
				return
			} catch {
				Issue.record("Unexpected clock error: \(error)")
				return
			}
		}
	}

	private func nonceCachingSigner() -> IsolatedDPopState {
		IsolatedDPopState(
			dpopKey: .generateP256(),
			decoder: { response, requestUrl in
				guard
					let nonce = response.response.headerFields[
						try .dpopNonce.tryUnwrap
					]
				else {
					return nil
				}
				return try .init(requestUrl: requestUrl, nonce: nonce)
			}
		)
	}

	private func nonceErrorResponse(nonce: String) throws -> HTTPDataResponse {
		var response = HTTPResponse(status: .badRequest)
		response.headerFields[try .dpopNonce.tryUnwrap] = nonce
		return .init(
			data: Data(#"{"error":"use_dpop_nonce"}"#.utf8),
			response: response
		)
	}

	//    @Test func singleDpopRequest() async throws {
	//		let request = URLRequest(
	//			url: try #require(URL(string: "example.com/endpoint"))
	//		)
	//
	//		let mockFetcher = MockFetcher { request in
	//
	//		}
	//
	//		let response = try await dpopSigner.authenticated(
	//			request: request,
	//			token: nil,
	//			fetcher: mockFetcher
	//		)
	//    }
}

extension IsolatedDPopState {
	func cache(nonce: OAuth.DPoP.IndexedNonce) {
		state.nonceCache.setObject(nonce, forKey: nonce.origin as NSString)
	}

	func cachedNonce(origin: String) -> String? {
		state.getNonce(origin: origin)?.nonce
	}
}

private enum NonceCacheTestError: Error {
	case unreadableResponse
	case missingResponse
}

private struct FixedResponseFetcher: HTTPFetcher {
	let response: HTTPDataResponse

	func data(for request: BundledHTTPRequest) async throws -> HTTPDataResponse {
		response
	}
}

private actor DPoPResponseSequenceFetcher: HTTPFetcher {
	private var responses: [HTTPDataResponse]
	private(set) var requestCount = 0

	init(responses: [HTTPDataResponse]) {
		self.responses = responses
	}

	func data(for request: BundledHTTPRequest) async throws -> HTTPDataResponse {
		guard !responses.isEmpty else {
			throw NonceCacheTestError.missingResponse
		}
		requestCount += 1
		return responses.removeFirst()
	}
}

extension JWT {
	init(string: String) throws {
		let components = string.split(separator: JWT.period)
		#expect(components.count == 3)
		self.init(
			header: .init(components[0]),
			payload: .init(components[1]),
			signature: .init(components[2])
		)
	}
}

extension JWT.JWK {

	func verifyP256(jwt: JWT) throws -> Bool {
		let signOver = (jwt.header + [JWT.period] + jwt.payload).utf8Data
		let signatureData = try #require(Data(base64URLEncoded: jwt.signature))

		return try p256Key.isValidSignature(
			.init(rawRepresentation: signatureData),
			for: SHA256.hash(data: signOver)
		)
	}

	var p256Key: P256.Signing.PublicKey {
		get throws {
			#expect(kty == "EC")
			#expect(crv == "P-256")
			let xComponent = try #require(Data(base64URLEncoded: x))
			let yComponent = try #require(Data(base64URLEncoded: y))

			// Public key consists of 04 | X | Y where X and Y are the same length
			// (Which, for P256, is 256 / 8 = 32 bytes each.)
			// https://developer.apple.com/forums/thread/680554
			let x963 = [UInt8(4)] + xComponent + yComponent

			return try P256.Signing.PublicKey(x963Representation: x963)
		}
	}
}
