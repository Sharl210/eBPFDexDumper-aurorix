package com.aurorix.ebpfdexdumper

/** The three capture modes shared by the UI preference and runner CLI. */
enum class CaptureMode(val cliValue: String) {
    FULL("full"),
    LIFECYCLE("lifecycle"),
    MINIMAL("minimal"),
    MAPS_ONLY("maps-only");

    companion object {
        /** Unknown or missing persisted values safely keep the established default. */
        fun fromValue(value: String?): CaptureMode =
            entries.firstOrNull { it.cliValue == value } ?: FULL

        /** Translate the visible radio choice into the runner's exact CLI value. */
        fun fromRadioButtonId(
            checkedId: Int,
            fullId: Int,
            lifecycleId: Int,
            mapsOnlyId: Int,
            minimalId: Int = -1,
        ): CaptureMode = when (checkedId) {
            lifecycleId -> LIFECYCLE
            mapsOnlyId -> MAPS_ONLY
            minimalId -> MINIMAL
            fullId -> FULL
            else -> FULL
        }
    }

    /** Resolve the radio ID used to restore this saved choice. */
    fun radioButtonId(
        fullId: Int,
        lifecycleId: Int,
        mapsOnlyId: Int,
        minimalId: Int = -1,
    ): Int = when (this) {
        FULL -> fullId
        LIFECYCLE -> lifecycleId
        MAPS_ONLY -> mapsOnlyId
        MINIMAL -> minimalId
    }
}
