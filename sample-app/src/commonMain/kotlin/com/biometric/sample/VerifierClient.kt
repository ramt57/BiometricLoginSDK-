package com.biometric.sample

import com.biometric.sdk.AttestationPayload
import com.biometric.sdk.EnrollmentArtifact
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.get
import io.ktor.client.request.parameter
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

@Serializable
data class ChallengeResponseDto(
    val challengeId: String,
    val userId: String,
    val nonceBase64: String,
    val expiresAtEpochMs: Long
)

@Serializable
data class AttestationDto(
    val type: String,
    val certificateChainDerBase64: List<String>? = null,
    val keyId: String? = null,
    val attestationObjectCborBase64: String? = null,
    val reason: String? = null
)

@Serializable
data class EnrollRequestDto(
    val userId: String,
    val alias: String,
    val challengeId: String,
    val platform: String,
    val securityLevel: String,
    val publicKeySpkiDerBase64: String,
    val attestation: AttestationDto
)

@Serializable
data class EnrollResponseDto(
    val enrolled: Boolean,
    val attestationStatus: String,
    val securityLevel: String,
    val summary: String,
    val reason: String? = null
)

@Serializable
data class VerifyRequestDto(
    val userId: String,
    val alias: String,
    val challengeId: String,
    val signatureDerBase64: String
)

@Serializable
data class VerifyResponseDto(
    val verified: Boolean,
    val reason: String
)

@OptIn(ExperimentalEncodingApi::class)
class VerifierClient(
    private val httpClient: HttpClient = HttpClient {
        install(ContentNegotiation) {
            json(
                Json {
                    ignoreUnknownKeys = true
                }
            )
        }
    }
) {
    suspend fun fetchChallenge(baseUrl: String, userId: String): ChallengeResponseDto {
        val cleanUrl = baseUrl.trimEnd('/')
        return httpClient.get("$cleanUrl/challenge") {
            parameter("userId", userId)
        }.body()
    }

    suspend fun enroll(
        baseUrl: String,
        userId: String,
        challengeId: String,
        platformName: String,
        artifact: EnrollmentArtifact
    ): EnrollResponseDto {
        val cleanUrl = baseUrl.trimEnd('/')
        val attestationDto = when (val att = artifact.attestation) {
            is AttestationPayload.AndroidKeyAttestation -> AttestationDto(
                type = "ANDROID_KEY_ATTESTATION",
                certificateChainDerBase64 = att.certificateChainDer.map { Base64.encode(it) }
            )
            is AttestationPayload.IosAppAttest -> AttestationDto(
                type = "IOS_APP_ATTEST",
                keyId = att.keyId,
                attestationObjectCborBase64 = Base64.encode(att.attestationObjectCbor)
            )
            is AttestationPayload.None -> AttestationDto(
                type = "NONE",
                reason = att.reason
            )
        }

        val req = EnrollRequestDto(
            userId = userId,
            alias = artifact.alias,
            challengeId = challengeId,
            platform = platformName,
            securityLevel = artifact.securityLevel.name,
            publicKeySpkiDerBase64 = Base64.encode(artifact.publicKeySpkiDer),
            attestation = attestationDto
        )

        return httpClient.post("$cleanUrl/enroll") {
            contentType(ContentType.Application.Json)
            setBody(req)
        }.body()
    }

    suspend fun verify(baseUrl: String, request: VerifyRequestDto): VerifyResponseDto {
        val cleanUrl = baseUrl.trimEnd('/')
        return httpClient.post("$cleanUrl/verify") {
            contentType(ContentType.Application.Json)
            setBody(request)
        }.body()
    }

    companion object {
        fun decodeNonceBase64Url(nonceBase64: String): ByteArray =
            Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL).decode(nonceBase64)

        fun encodeSignatureBase64(signatureDer: ByteArray): String =
            Base64.encode(signatureDer)
    }
}
