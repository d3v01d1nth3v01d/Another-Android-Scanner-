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
 * Enforces Room compile-time verified parameterized `@Query` statements by disallowing raw SQLite
 * query execution APIs (`SimpleSQLiteQuery`, `rawQuery`, `execSQL`).
 */
class RawSqlQueryDetector : Detector(), SourceCodeScanner {

    override fun getApplicableMethodNames(): List<String> = listOf("rawQuery", "execSQL")

    override fun getApplicableConstructorTypes(): List<String> = listOf(
        "androidx.sqlite.db.SimpleSQLiteQuery"
    )

    override fun visitMethodCall(
        context: JavaContext,
        node: UCallExpression,
        method: PsiMethod
    ) {
        val evaluator = context.evaluator
        val isSqliteDb = SQLITE_DB_CLASSES.any { evaluator.isMemberInSubClassOf(method, it, false) }
        if (isSqliteDb) {
            context.report(
                issue = ISSUE,
                scope = node,
                location = context.getLocation(node),
                message = "Raw SQL execution via `${method.name}` is disallowed; use a compile-time " +
                    "verified Room `@Query` with bound parameters instead."
            )
        }
    }

    override fun visitConstructor(
        context: JavaContext,
        node: UCallExpression,
        constructor: PsiMethod
    ) {
        context.report(
            issue = ISSUE,
            scope = node,
            location = context.getLocation(node),
            message = "`SimpleSQLiteQuery` bypasses Room compile-time SQL validation; use a " +
                "parameterized `@Query` DAO method instead."
        )
    }

    companion object {
        private val SQLITE_DB_CLASSES = setOf(
            "android.database.sqlite.SQLiteDatabase",
            "androidx.sqlite.db.SupportSQLiteDatabase"
        )

        val ISSUE: Issue = Issue.create(
            id = "SakiRawSqlQuery",
            briefDescription = "Avoid raw SQLite queries; use Room parameterized @Query",
            explanation = "SAKI Telemetry requires all persistence queries to use Room DAO " +
                "`@Query` annotations with bound parameters to eliminate SQL injection risk and " +
                "enforce compile-time schema verification.",
            category = Category.SECURITY,
            priority = 8,
            severity = Severity.ERROR,
            implementation = Implementation(
                RawSqlQueryDetector::class.java,
                Scope.JAVA_FILE_SCOPE
            )
        )
    }
}
