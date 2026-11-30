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

import com.android.tools.lint.client.api.IssueRegistry
import com.android.tools.lint.client.api.Vendor
import com.android.tools.lint.detector.api.CURRENT_API
import com.android.tools.lint.detector.api.Issue

/**
 * Registers SAKI Telemetry project-wide Android Lint security and coding-standard detectors.
 */
class SakiIssueRegistry : IssueRegistry() {

    override val issues: List<Issue> = listOf(
        UnsafeLogCallDetector.ISSUE,
        WeakCryptoAlgorithmDetector.ISSUE,
        RawSqlQueryDetector.ISSUE,
        HardcodedSecretDetector.ISSUE
    )

    override val api: Int = CURRENT_API

    override val minApi: Int = 14

    override val vendor: Vendor = Vendor(
        vendorName = "SAKI Telemetry",
        identifier = "com.saki.telemetry:lint-checks",
        feedbackUrl = "https://github.com/d3v01d1nth3v01d/Another-Android-Scanner-"
    )
}
