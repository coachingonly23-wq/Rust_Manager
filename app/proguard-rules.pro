# Keep Rust JNI bridge untouched by R8
-keep class com.rustmanager.app.core.RustCore { *; }
-keepclasseswithmembernames class com.rustmanager.app.core.RustCore {
    native <methods>;
}
