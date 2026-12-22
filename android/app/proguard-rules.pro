# JNA / lazysodium bind native functions by reflection.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class com.goterl.lazysodium.** { *; }
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
# kotlinx.serialization models persisted in the encrypted keystore
-keep,includedescriptorclasses class dev.entchat.core.**$$serializer { *; }
-keepclassmembers class dev.entchat.core.** { *** Companion; kotlinx.serialization.KSerializer serializer(...); }
-dontwarn org.slf4j.**
