import Foundation
import GermConvenience
import HTTPTypes
import Testing

@testable import OAuth4Swift

@Suite("Protected resource discovery")
struct ResourceDiscoveryTests {
	@Test("Inserts the well-known path after the host")
	func insertsWellKnownPathAfterHost() async throws {
		let requestedURL = try await requestedURL(
			for: "https://resource.example.com"
		)

		#expect(
			requestedURL.absoluteString
				== "https://resource.example.com/.well-known/oauth-protected-resource"
		)
	}

	@Test("Removes the root trailing slash before insertion")
	func removesRootTrailingSlash() async throws {
		let requestedURL = try await requestedURL(
			for: "https://resource.example.com/"
		)

		#expect(
			requestedURL.absoluteString
				== "https://resource.example.com/.well-known/oauth-protected-resource"
		)
	}

	@Test("Preserves a resource path after the well-known path")
	func preservesResourcePath() async throws {
		let requestedURL = try await requestedURL(
			for: "https://resource.example.com/resource1"
		)

		#expect(
			requestedURL.absoluteString
				== "https://resource.example.com/.well-known/oauth-protected-resource/resource1"
		)
	}

	@Test("Preserves percent encoding and query parameters")
	func preservesPercentEncodingAndQuery() async throws {
		let requestedURL = try await requestedURL(
			for: "https://resource.example.com/tenant%20one?view=full%20details"
		)

		#expect(
			requestedURL.absoluteString
				== "https://resource.example.com/.well-known/oauth-protected-resource/tenant%20one?view=full%20details"
		)
	}

	private func requestedURL(for resource: String) async throws -> URL {
		let fetcher = RequestURLFetcher()
		let metadata = try await fetcher.resourceDiscoveryRequest(
			url: try #require(URL(string: resource))
		)

		#expect(metadata == nil)
		return try #require(await fetcher.requestedURL)
	}
}

private actor RequestURLFetcher: HTTPFetcher {
	private(set) var requestedURL: URL?

	func data(for request: BundledHTTPRequest) async throws -> HTTPDataResponse {
		requestedURL = request.request.url
		return HTTPDataResponse(
			data: Data(),
			response: .init(status: .notFound)
		)
	}
}
