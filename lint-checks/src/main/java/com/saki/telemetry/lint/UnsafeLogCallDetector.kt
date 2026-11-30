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
import com.android.tools.lint.detector.api.Detector
import com.android.tools.lint.detector.api.Implementation
import com.android.tools.lint.detector.api.Issue
import com.android.tools.lint.detector.api.JavaContext
import com.android.tools.lint.detector.api.Scope
import com.android.tools.lint.detector.api.Severity
import com.android.tools.lint.detector.api.SourceCodeScanner
import com.intellij.psi.PsiMethod
import org.jetbrains.uast.UCallExpression

/**
 * Prevents direct logcat or stdout/stderr writes in production Android sources so sensitive
 * telemetry verdicts, IoC indicators, and Keystore metadata are never leaked into device logs.
 */
class UnsafeLogCallDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf(
        "v",
        "d",
        "i",
        "w",
        "e",
        "wtf",
        "println",
        "print"
    )

    override fun visitMethodCall(
        context: JavaContext,
        node: UCallExpression,
        method: PsiMethod
    ) {
        val evaluator = context.evaluator
        val isAndroidLog = evaluator.isMemberInClass(method, "android.util.Log")
        val isPrintStream = evaluator.isMemberInClass(method, "java.io.PrintStream") &&
            (method.name == "println" || method.name == "print")
        val isKotlinConsole = evaluator.isMemberInClass(method, "kotlin.io.ConsoleKt") &&
            (method.name == "println" || method.name == "print")

        if (isAndroidLog || isPrintStream || isKotlinConsole) {
            context.report(
                issue = ISSUE,
                scope = node,
                location = context.getLocation(node),
                message = "Direct logging via `${method.containingClass?.name}.${method.name}` is " +
                    "disallowed in production code to prevent telemetry or Keystore metadata leakage."
            )
        }
    }

    companion object {
        val ISSUE: Issue = Issue.create(
            id = "SakiUnsafeLogCall",
            briefDescription = "Avoid direct android.util.Log or stdout logging",
            explanation = "SAKI Telemetry prohibits direct `android.util.Log`, `System.out`, and " +
                "`kotlin.io.println` calls in production code to prevent leaking network telemetry, " +
                "IoC payloads, or cryptographic state into system logs.",
            category = Category.SECURITY,
            priority = 8,
            severity = Severity.ERROR,
            implementation = Implementation(
                UnsafeLogCallDetector::class.java,
                Scope.JAVA_FILE_SCOPE
            )
        )
    }
}
