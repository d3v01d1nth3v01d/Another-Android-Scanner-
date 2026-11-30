# =============================================================================
# SAKI Telemetry — R8 Full Mode / ProGuard Release Minification Rules
# =============================================================================

# Preserve debug metadata and reflection-critical class attributes for R8 full mode
-keepattributes *Annotation*, InnerClasses, Signature, EnclosingMethod, SourceFile, LineNumberTable
-repackageclasses 'o'

# Strip non-error Log and Timber calls in release builds to eliminate telemetry/IOC leakage
# and dead string-template allocations from release DEX bytecode
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
-assumenosideeffects class timber.log.Timber {
    public static void v(...);
    public static void d(...);
    public static void i(...);
    public static void w(...);
    public static void e(...);
    public static void wtf(...);
    public static timber.log.Timber$Tree tag(java.lang.String);
}
-assumenosideeffects class timber.log.Timber$Forest {
    public void v(...);
    public void d(...);
    public void i(...);
    public void w(...);
    public void e(...);
    public void wtf(...);
    public timber.log.Timber$Tree tag(java.lang.String);
}

# Preserve @Keep annotated telemetry models, settings, and WorkManager workers
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers @androidx.annotation.Keep class * { *; }

# -----------------------------------------------------------------------------
# Room Persistence Library (Database, Entities, Base/Sub DAOs, *_Impl classes)
# -----------------------------------------------------------------------------
-keep class * extends androidx.room.RoomDatabase {
    <init>(...);
}
-keep class com.saki.telemetry.data.SakiDatabase_Impl { *; }
-keep class com.saki.telemetry.data.**_Impl { *; }
-keep @androidx.room.Entity class * { *; }
-keep @androidx.room.DatabaseView class * { *; }
-keep @androidx.room.Dao interface * { *; }
-keep @androidx.room.Dao class * { *; }
-keep interface com.saki.telemetry.data.BaseTelemetryDao { *; }
-keep interface com.saki.telemetry.data.TelemetryEntity { *; }
-keepclassmembers class * extends androidx.room.RoomDatabase {
    @androidx.room.TypeConverters *;
}
-dontwarn androidx.room.paging.**

# -----------------------------------------------------------------------------
# Kotlinx Serialization (@Serializable models, generated serializers & routes)
# -----------------------------------------------------------------------------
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
-keep @kotlinx.serialization.Serializable class com.saki.telemetry.** { *; }
-keepclassmembers enum com.saki.telemetry.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# -----------------------------------------------------------------------------
# Kotlinx Coroutines (ServiceLoader dispatchers, volatile fields & debug strip)
# -----------------------------------------------------------------------------
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-keepclassmembers class kotlinx.coroutines.android.AndroidDispatcherFactory {
    <init>();
}
-keepclassmembers class kotlinx.coroutines.android.AndroidExceptionPreHandler {
    <init>();
}
-keepclassmembernames class kotlinx.** {
    volatile <fields>;
}
-assumenosideeffects class kotlinx.coroutines.DebugKt {
    boolean getASSERTIONS_ENABLED() return false;
    boolean getDEBUG() return false;
    boolean getRECOVER_STACK_TRACES() return false;
}
-dontwarn kotlinx.coroutines.debug.**

# -----------------------------------------------------------------------------
# Jetpack DataStore Preferences (Protobuf lite backing store)
# -----------------------------------------------------------------------------
-keepclassmembers class * extends androidx.datastore.preferences.protobuf.GeneratedMessageLite {
    <fields>;
}

# -----------------------------------------------------------------------------
# WorkManager (Custom workers instantiated via SakiWorkerFactory)
# -----------------------------------------------------------------------------
-keep class com.saki.telemetry.engine.SakBatchSimulationWorker { *; }
-keep class * extends androidx.work.CoroutineWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters, ...);
}

# -----------------------------------------------------------------------------
# Jetpack App Startup (Initializers instantiated reflectively by AppInitializer)
# -----------------------------------------------------------------------------
-keep class com.saki.telemetry.startup.** implements androidx.startup.Initializer {
    public <init>();
}

# -----------------------------------------------------------------------------
# Stage 2 Shizuku UID 2000 AIDL & UserService (instantiated reflectively in app_process)
# -----------------------------------------------------------------------------
-keep class com.saki.telemetry.shizuku.ISakiShizukuCollector { *; }
-keep class com.saki.telemetry.shizuku.ISakiShizukuCollector$** { *; }
-keep class com.saki.telemetry.shizuku.SakiShizukuUserService {
    public <init>(...);
    *;
}
-keep class rikka.shizuku.** { *; }
-dontwarn rikka.shizuku.**
