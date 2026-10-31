// Add this file ONLY to Spider Wallet's XCTest target (not the production app target).
import XCTest
import CryptoKit

final class SpiderDevnetSignerTests: XCTestCase {
    func testRustFixture() {
        XCTAssertTrue(SpiderDevnetSigner.verifyProtocolFixture())
    }

    func testDevnetAddressAndLocalSigning() throws {
        let key = Curve25519.Signing.PrivateKey()
        let address = SpiderDevnetSigner.address(for: key.publicKey.rawRepresentation)
        XCTAssertTrue(address.hasPrefix("spider1"))
        let transfer = try SpiderDevnetSigner.makeSPDTransfer(from: address,
                                                               to: address, amountAtomic: 1000,
                                                               nonce: 0, certifiedHeight: 2)
        let signed = try SpiderDevnetSigner.sign(transfer, privateKey: key)
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
        let signature = try XCTUnwrap(Data(spiderHex: signed.signature))
        XCTAssertTrue(pub.isValidSignature(signature, for: transfer.canonicalSigningBytes()))
        XCTAssertEqual(signed.id().count, 64)
        XCTAssertEqual(signed.public_key.count, 64)
    }
}
