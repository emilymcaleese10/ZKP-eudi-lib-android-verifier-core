/*
 * Copyright (c) 2025 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.verifier.core.testsupport

import eu.europa.ec.eudi.verifier.core.transfer.TransferEvent
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.fail

/**
 * Records [TransferEvent]s and lets a test wait for a specific one.
 *
 * Today the library delivers events synchronously. After the Multipaz upgrade, parsing becomes a
 * `suspend` call and may be moved onto a coroutine, so events could arrive on another thread a
 * moment later. Waiting with a timeout keeps these tests valid in both cases.
 */
class CapturingTransferListener : TransferEvent.Listener {

    val events: MutableList<TransferEvent> = CopyOnWriteArrayList()
    private val queue = LinkedBlockingQueue<TransferEvent>()

    override fun onEvent(event: TransferEvent) {
        println("[transfer-event] $event")
        events += event
        queue += event
    }

    /** Waits for the next event of type [T], skipping others. Fails with the event history on timeout. */
    inline fun <reified T : TransferEvent> await(timeoutMs: Long = DEFAULT_TIMEOUT_MS): T {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val remaining = deadline - System.currentTimeMillis()
            val next = if (remaining > 0) poll(remaining) else null
            when {
                next is T -> return next
                next == null -> fail(
                    "Timed out after ${timeoutMs}ms waiting for ${T::class.simpleName}. " +
                            "Events received: ${events.joinToString { it.describe() }}"
                )
            }
        }
    }

    /** Waits for the first terminal event: a response or an error. */
    fun awaitOutcome(timeoutMs: Long = DEFAULT_TIMEOUT_MS): TransferEvent {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val remaining = deadline - System.currentTimeMillis()
            val next = if (remaining > 0) poll(remaining) else null
            when (next) {
                is TransferEvent.ResponseReceived, is TransferEvent.Error -> return next
                null -> fail(
                    "Timed out after ${timeoutMs}ms waiting for ResponseReceived or Error. " +
                            "Events received: ${events.joinToString { it.describe() }}"
                )
                else -> Unit
            }
        }
    }

    fun poll(timeoutMs: Long): TransferEvent? = queue.poll(timeoutMs, TimeUnit.MILLISECONDS)

    fun history(): String = if (events.isEmpty()) "(no events)" else events.joinToString("\n") { it.describe() }

    companion object {
        const val DEFAULT_TIMEOUT_MS = 5_000L

        fun TransferEvent.describe(): String = when (this) {
            is TransferEvent.Error -> "Error(${error::class.qualifiedName}: ${error.message})"
            is TransferEvent.ResponseReceived -> "ResponseReceived(${response.deviceResponseBytes.size} bytes)"
            else -> toString()
        }
    }
}
