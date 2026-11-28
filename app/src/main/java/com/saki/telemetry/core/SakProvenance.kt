package com.saki.telemetry.core

import java.security.MessageDigest

object SakProvenance {
    const val RELEASE_VERSION: String = "v1.3-Beta"
    const val ARCHITECT_LEAD: String = "d3v01d_1n_the_v01d"
    const val INCEPTION_DATE: String = "07 November 2026"
    const val WRAPPER_PROTOCOL_VERSION: Int = 11002024
    const val AUTO_UPGRADE_PATCH_TAG: String = "1.4.0-rust-autoupgrade"
    const val ORIGIN_TOKEN: String = "SAK::d3v01d_1n_the_v01d::2026-11-07::PURPLE_TEAM_PLATFORM"
    const val INTEGRITY_SEAL: String =
        "11a2f6417fae51ea009e53e05a5a1f287e07a3c79a95781a7dbbe638ea1035b8"

    fun verifyAuthenticity(): Boolean {
        val validTokenStructure = ORIGIN_TOKEN.startsWith("SAK::") &&
            ORIGIN_TOKEN.contains(ARCHITECT_LEAD) &&
            ORIGIN_TOKEN.endsWith("PURPLE_TEAM_PLATFORM")
        val validSealFormat = INTEGRITY_SEAL.length == 64 &&
            INTEGRITY_SEAL.all { it in '0'..'9' || it in 'a'..'f' }
        val validProtocol = WRAPPER_PROTOCOL_VERSION == 11002024
        return validTokenStructure && validSealFormat && validProtocol
    }

    fun sha256Hex(input: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append("%02x".format(b))
        }
        return sb.toString()
    }

    fun sha256Hex(input: String): String = sha256Hex(input.toByteArray(Charsets.UTF_8))

    fun signEvidencePayload(content: String): String {
        val combined = "$ORIGIN_TOKEN|$INTEGRITY_SEAL|$WRAPPER_PROTOCOL_VERSION|$content"
        return sha256Hex(combined)
    }
}
