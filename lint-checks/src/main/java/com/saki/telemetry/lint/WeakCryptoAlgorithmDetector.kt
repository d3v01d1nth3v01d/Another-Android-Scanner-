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

import com.android.tools.lint.detector.api.Category
import com.android.tools.lint.detector.api.ConstantEvaluator
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import com.intellij.psi.PsiMethod
import org.jetbrains.uast.UCallExpression
import java.util.Locale

/**
 * Flags broken or legacy cryptographic algorithms (MD5, SHA-1, DES, RC4, ECB mode) in JCA APIs.
 */
class WeakCryptoAlgorithmDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf("getInstance")

    override fun visitMethodCall(
        context: JavaContext,
        node: UCallExpression,
        method: PsiMethod
    ) {
        val evaluator = context.evaluator
        val isJcaFactory = JCA_FACTORY_CLASSES.any { evaluator.isMemberInClass(method, it) }
        if (!isJcaFactory) return

        val algorithmArg = node.valueArguments.firstOrNull() ?: return
        val algorithm = ConstantEvaluator.evaluateString(context, algorithmArg, false) ?: return
        val normalized = algorithm.trim().uppercase(Locale.US)

        if (isWeakAlgorithm(normalized)) {
            context.report(
                issue = ISSUE,
                scope = algorithmArg,
                location = context.getLocation(algorithmArg),
                message = "Weak cryptographic algorithm `$algorithm` is prohibited. Use SHA-256+, " +
                    "HmacSHA256+, or authenticated AES/GCM/NoPadding instead."
            )
        }
    }

    private fun isWeakAlgorithm(normalized: String): Boolean {
        val baseAlgorithm = normalized.substringBefore('/')
        val usesEcbMode = normalized.contains("/ECB/") || normalized.endsWith("/ECB")
        val isBareAes = normalized == "AES"
        return baseAlgorithm in BANNED_ALGORITHMS || usesEcbMode || isBareAes
    }

    companion object {
        private val JCA_FACTORY_CLASSES = setOf(
            "java.security.MessageDigest",
            "javax.crypto.Cipher",
            "javax.crypto.Mac",
            "javax.crypto.KeyGenerator",
            "javax.crypto.SecretKeyFactory"
        )

        private val BANNED_ALGORITHMS = setOf(
            "MD2",
            "MD5",
            "SHA",
            "SHA1",
            "SHA-1",
            "DES",
            "DESEDE",
            "3DES",
            "RC2",
            "RC4",
            "ARCFOUR",
            "HMACMD5",
            "HMACSHA1"
        )

        val ISSUE: Issue = Issue.create(
            id = "SakiWeakCryptoAlgorithm",
            briefDescription = "Prohibited weak cryptographic algorithm or cipher mode",
            explanation = "SAKI Telemetry requires modern cryptographic primitives (SHA-256+, " +
                "HmacSHA256+, AES/GCM/NoPadding). Legacy digests (MD5, SHA-1), weak ciphers " +
                "(DES, 3DES, RC4), and ECB/unspecified block modes are disallowed.",
            category = Category.SECURITY,
            priority = 9,
            severity = Severity.ERROR,
            implementation = Implementation(
                WeakCryptoAlgorithmDetector::class.java,
                Scope.JAVA_FILE_SCOPE
            )
        )
    }
}
