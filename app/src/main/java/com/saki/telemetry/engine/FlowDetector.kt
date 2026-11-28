package com.saki.telemetry.engine

/**
 * Contract for evaluating a synthetic or captured flow record into a structured verdict.
 */
interface FlowDetector {
    val engineId: String

    suspend fun evaluateFlow(payload: FlowTelemetryPayload): FlowAnomalyVerdict

    fun evaluateFlowSync(payload: FlowTelemetryPayload): FlowAnomalyVerdict

    fun computeShannonEntropy(bytes: ByteArray): Float
}
