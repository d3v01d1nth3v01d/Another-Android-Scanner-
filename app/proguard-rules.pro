# Preserve @Keep annotated telemetry models across Kotlin/native boundaries
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers @androidx.annotation.Keep class * { *; }
