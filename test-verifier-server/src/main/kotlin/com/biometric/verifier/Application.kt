package com.biometric.verifier

import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.serialization.json.Json

fun main() {
    embeddedServer(CIO, host = "0.0.0.0", port = 8080) {
        verifierModule()
    }.start(wait = true)
}

fun Application.verifierModule(service: VerifierService = VerifierService()) {
    install(ContentNegotiation) {
        json(
            Json {
                ignoreUnknownKeys = true
                prettyPrint = false
            }
        )
    }

    routing {
        get("/health") {
            call.respond(HttpStatusCode.OK, mapOf("status" to "ok"))
        }

        get("/challenge") {
            val userId = call.request.queryParameters["userId"]?.trim().orEmpty()
            if (userId.isEmpty()) {
                call.respond(HttpStatusCode.BadRequest, ErrorResponse("Query parameter userId is required"))
                return@get
            }
            call.respond(HttpStatusCode.OK, service.issueChallenge(userId))
        }

        post("/enroll") {
            val request = call.receive<EnrollRequest>()
            val result = service.enrollKey(request)
            val status = if (result.enrolled) HttpStatusCode.OK else HttpStatusCode.BadRequest
            call.respond(status, result)
        }

        post("/verify") {
            val request = call.receive<VerifyRequest>()
            val result = service.verifySignature(request)
            call.respond(HttpStatusCode.OK, result)
        }
    }
}
