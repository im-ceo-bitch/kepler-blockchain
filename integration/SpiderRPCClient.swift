// Spider Wallet reference adapter, NOT wired into the iOS app yet.
// Dev-only read operations: local blocks are NOT final, no production endpoints.
// Do NOT disable App Transport Security or expose the dev HTTP port on the internet.
import Foundation

struct SpiderNodeStatus: Decodable {
    let network: String
    let chain_id: String
    let height: UInt64
    let genesis_hash: String
    let state_root: String
    let latest_hash: String?
    let pending: Int
    let consensus: Bool
    let p2p: Bool
    let real_usdt: Bool
}

struct SpiderAccountResponse: Decodable {
    let chain_id: String
    let height: UInt64
    let address: String
    let nonce: UInt64
    let balances: [String: UInt64]
    let finality: String
}

enum SpiderRPCError: Error {
    case invalidResponse
    case incompatibleNetwork
    case notFinalized
}

struct SpiderRPCClient {
    let baseURL: URL
    let expectedChainID: String

    func status() async throws -> SpiderNodeStatus {
        let result: SpiderNodeStatus = try await get("v1/status")
        guard result.chain_id == expectedChainID else { throw SpiderRPCError.incompatibleNetwork }
        return result
    }

    func account(address: String) async throws -> SpiderAccountResponse {
        let result: SpiderAccountResponse = try await get("v1/accounts/\(address)")
        guard result.chain_id == expectedChainID && result.address == address else {
            throw SpiderRPCError.incompatibleNetwork
        }
        return result // Display ONLY as local test data; do not label it confirmed.
    }

    private func get<T: Decodable>(_ route: String) async throws -> T {
        let url = baseURL.appendingPathComponent(route)
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 6
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let response = response as? HTTPURLResponse, response.statusCode == 200 else {
            throw SpiderRPCError.invalidResponse
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
