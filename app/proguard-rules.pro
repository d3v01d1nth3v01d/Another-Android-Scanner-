# Preserve @Keep annotated telemetry models and WorkManager workers
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers @androidx.annotation.Keep class * { *; }

# Keep kotlinx.serialization generated serializers for @Serializable models & navigation routes
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.saki.telemetry.**$$serializer { *; }
-keepclassmembers class com.saki.telemetry.** {
    *** Companion;
}
-keepclasseswithmembers class com.saki.telemetry.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep custom WorkManager workers instantiated via SakiWorkerFactory
-keep class com.saki.telemetry.engine.SakBatchSimulationWorker { *; }
