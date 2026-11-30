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

import com.android.tools.lint.checks.infrastructure.LintDetectorTest.kotlin
import com.android.tools.lint.checks.infrastructure.TestLintTask.lint
import org.junit.Test

class SakiLintDetectorsTest {

    private val androidLogStub = kotlin(
        """
        package android.util
        object Log {
            @JvmStatic fun d(tag: String, msg: String): Int = 0
            @JvmStatic fun e(tag: String, msg: String): Int = 0
        }
        """
    ).indented()

    private val sqliteStub = kotlin(
        """
        package androidx.sqlite.db
        class SimpleSQLiteQuery(val query: String)
        interface SupportSQLiteDatabase {
            fun execSQL(sql: String)
        }
        """
    ).indented()

    @Test
    fun unsafeLogCallDetector_flagsAndroidLogAndPrintln() {
        lint()
            .files(
                androidLogStub,
                kotlin(
                    """
                    package com.saki.telemetry.sample
                    import android.util.Log

                    class BadLogger {
                        fun leak(secret: String) {
                            Log.d("SAKI", secret)
                            println(secret)
                        }
                    }
                    """
                ).indented()
            )
            .issues(UnsafeLogCallDetector.ISSUE)
            .run()
            .expectErrorCount(2)
            .expectContains("SakiUnsafeLogCall")
    }

    @Test
    fun weakCryptoAlgorithmDetector_flagsWeakDigestsAndEcbButAllowsSha256AndGcm() {
        lint()
            .files(
                kotlin(
                    """
                    package com.saki.telemetry.sample
                    import java.security.MessageDigest
                    import javax.crypto.Cipher
                    import javax.crypto.Mac

                    class CryptoCheck {
                        fun bad() {
                            MessageDigest.getInstance("MD5")
                            MessageDigest.getInstance("SHA-1")
                            Cipher.getInstance("AES/ECB/PKCS5Padding")
                            Mac.getInstance("HmacSHA1")
                        }

                        fun good() {
                            MessageDigest.getInstance("SHA-256")
                            Cipher.getInstance("AES/GCM/NoPadding")
                            Mac.getInstance("HmacSHA256")
                        }
                    }
                    """
                ).indented()
            )
            .issues(WeakCryptoAlgorithmDetector.ISSUE)
            .run()
            .expectErrorCount(4)
            .expectContains("SakiWeakCryptoAlgorithm")
    }

    @Test
    fun rawSqlQueryDetector_flagsSimpleSqliteQueryAndExecSql() {
        lint()
            .files(
                sqliteStub,
                kotlin(
                    """
                    package com.saki.telemetry.sample
                    import androidx.sqlite.db.SimpleSQLiteQuery
                    import androidx.sqlite.db.SupportSQLiteDatabase

                    class UnsafeDao {
                        fun run(db: SupportSQLiteDatabase, id: String) {
                            SimpleSQLiteQuery("SELECT * FROM verdicts WHERE id = '${'$'}id'")
                            db.execSQL("DELETE FROM verdicts")
                        }
                    }
                    """
                ).indented()
            )
            .issues(RawSqlQueryDetector.ISSUE)
            .run()
            .expectErrorCount(2)
            .expectContains("SakiRawSqlQuery")
    }

    @Test
    fun hardcodedSecretDetector_flagsHardcodedSecretButAllowsSafeAliases() {
        lint()
            .files(
                kotlin(
                    """
                    package com.saki.telemetry.sample

                    class SecretConfig {
                        val apiKey = "super_secret_token_12345"
                        val secretKeyAlias = "saki_hmac_primary_v1"
                        val authToken = ""
                    }
                    """
                ).indented()
            )
            .issues(HardcodedSecretDetector.ISSUE)
            .run()
            .expectErrorCount(1)
            .expectContains("SakiHardcodedSecret")
    }
}
