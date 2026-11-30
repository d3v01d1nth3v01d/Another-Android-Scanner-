/*
 * Copyright 2026 SAKI Telemetry Contributors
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
package com.saki.telemetry.lint

import com.android.tools.lint.client.api.UElementHandler
import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.ConstantEvaluator
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import org.jetbrains.uast.UElement
import org.jetbrains.uast.UField
import org.jetbrains.uast.ULocalVariable
import org.jetbrains.uast.UVariable
import java.util.Locale

/**
 * Flags hardcoded secret or credential string literals assigned to sensitive fields or variables.
 */
class HardcodedSecretDetector : Detector(), SourceCodeScanner {

    override fun getApplicableUastTypes(): List<Class<out UElement>> = listOf(
        UField::class.java,
        ULocalVariable::class.java
    )

    override fun createUastHandler(context: JavaContext): UElementHandler = object : UElementHandler() {
        override fun visitField(node: UField) {
            inspectVariable(context, node)
        }

        override fun visitLocalVariable(node: ULocalVariable) {
            inspectVariable(context, node)
        }
    }

    private fun inspectVariable(context: JavaContext, variable: UVariable) {
        val name = variable.name?.takeIf { isSuspiciousSecretName(it) } ?: return
        val initializer = variable.uastInitializer ?: return
        val literal = ConstantEvaluator.evaluateString(context, initializer, false)?.trim()
        if (literal != null && literal.length >= MIN_SECRET_LENGTH) {
            context.report(
                issue = ISSUE,
                scope = initializer,
                location = context.getLocation(initializer),
                message = "Potential hardcoded credential assigned to `$name`. Store keys in Android " +
                    "Keystore or inject secrets via BuildConfig/environment configuration."
            )
        }
    }

    private fun isSuspiciousSecretName(rawName: String): Boolean {
        val normalized = rawName
            .replace(CAMEL_BOUNDARY_REGEX, "$1_$2")
            .lowercase(Locale.US)
        if (SAFE_SUFFIXES.any { normalized.endsWith(it) }) return false
        return SECRET_NAME_REGEX.containsMatchIn(normalized)
    }

    companion object {
        private const val MIN_SECRET_LENGTH = 8
        private val CAMEL_BOUNDARY_REGEX = Regex("([a-z0-9])([A-Z])")
        private val SECRET_NAME_REGEX = Regex(
            "(^|_)(api_key|secret_key|private_key|hmac_secret|access_token|auth_token|" +
                "bearer_token|client_secret|master_password|db_password|signing_secret)($|_)"
        )
        private val SAFE_SUFFIXES = setOf(
            "_alias",
            "_header",
            "_id",
            "_label",
            "_name",
            "_param",
            "_pref",
            "_property"
        )

        val ISSUE: Issue = Issue.create(
            id = "SakiHardcodedSecret",
            briefDescription = "Hardcoded secret or credential literal",
            explanation = "Credentials, API keys, and signing secrets must never be hardcoded in " +
                "source files. Use Android Keystore for runtime signing keys or inject build-time " +
                "configuration via BuildConfig.",
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(
                HardcodedSecretDetector::class.java,
                Scope.JAVA_FILE_SCOPE
            )
        )
    }
}
