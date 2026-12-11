plugins {
    kotlin("jvm") version "2.0.21" apply false
    kotlin("android") version "2.0.21" apply false
    id("com.android.library") version "8.7.2" apply false
}

allprojects {
    group = property("msb.group").toString()
    version = property("msb.version").toString()
}
