package com.rustmanager.app.core

import java.io.File

/**
 * Pure-Rust JNI bridge for Rust Manager (librust_manager_core.so).
 * ZERO heavy Java engines — all parsing, searching, AntiSplit, ARSC merging,
 * AXML decode/encode, DEX/Smali/Java, signing, hashing, ELF audits, and
 * game engine dumping run natively in Rust.
 */
object RustCore {

    @JvmStatic
    val isAvailable: Boolean = try {
        System.loadLibrary("rust_manager_core")
        true
    } catch (_: Throwable) {
        false
    }

    @JvmStatic external fun nativeHashAll(path: String): String?
    @JvmStatic external fun nativeSearchFile(path: String, query: String, matchCase: Boolean, maxHits: Int): String?
    @JvmStatic external fun nativeInspectElf(path: String, maxSyms: Int, maxStrs: Int): String?
    @JvmStatic external fun nativeScanApkDexSummary(path: String, maxPerKind: Int): String?
    @JvmStatic external fun nativeAuditApk16KbElf(path: String): String?
    @JvmStatic external fun nativeBuildSmaliFlowDot(smaliPath: String?, rawSmaliOrNull: String?, methodName: String): String?
    @JvmStatic external fun nativeSearchApkDexFast(path: String, query: String, mode: Int, matchCase: Boolean, maxHits: Int): String?
    @JvmStatic external fun nativeZipAlignApk(srcPath: String, dstPath: String): String?
    @JvmStatic external fun nativeDupFingerprint(path: String, fullSha256: Boolean): String?
    @JvmStatic external fun nativeReadManifestQuick(apkOrManifestPath: String): String?
    @JvmStatic external fun nativeDiffFiles(leftPath: String, rightPath: String, maxLines: Int): String?
    @JvmStatic external fun nativeScanApkEngines(apkPath: String): String?
    @JvmStatic external fun nativeDumpEngineToDir(apkPath: String, engineId: String, outDir: String): String?
    @JvmStatic external fun nativeSearchDir(dirPath: String, query: String, subfolders: Boolean, matchCase: Boolean, maxHits: Int): String?
    @JvmStatic external fun nativeSearchArchive(archivePath: String, query: String, subfolders: Boolean, matchCase: Boolean, maxHits: Int): String?
    @JvmStatic external fun nativeMergeSplitApksRaw(joinedPaths: String, dstPath: String): String?
    @JvmStatic external fun nativeIndexApkDexClasses(apkPath: String, maxClasses: Int): String?
    @JvmStatic external fun nativeExtractZipToDir(zipPath: String, dstDir: String): String?
    @JvmStatic external fun nativeDirSize(dirPath: String): Long
    @JvmStatic external fun nativeReadArscSummary(apkOrArscPath: String): String?
    @JvmStatic external fun nativeDisassembleClassSmali(dexPath: String, classDesc: String): String?
    @JvmStatic external fun nativeDecompileClassJava(dexPath: String, classDesc: String): String?
    @JvmStatic external fun nativeDecodeAxml(axmlPath: String): String?
    @JvmStatic external fun nativeEncodeAxml(xmlText: String, outAxmlPath: String): String?
    @JvmStatic external fun nativeVerifyApkSignature(apkPath: String): String?
    @JvmStatic external fun nativeReadArscDetails(arscPath: String): String?
    @JvmStatic external fun nativeAssembleSmaliToDex(smaliText: String, outDexPath: String): String?
    @JvmStatic external fun nativeBuildApkFromDir(srcDir: String, outApkPath: String): String?
    @JvmStatic external fun nativeSignApkV123(apkPath: String, keyDerPath: String, certDerPath: String, outApkPath: String): String?
    @JvmStatic external fun nativeSignApkAuto(apkPath: String, outApkPath: String): String?
    @JvmStatic external fun nativeReplaceArscString(arscPath: String, findStr: String, replaceStr: String, outArscPath: String): String?
    @JvmStatic external fun nativeBuildDexFromSmaliDir(smaliDir: String, outDexPath: String): String?
    @JvmStatic external fun nativeHexDump(filePath: String, offset: Long, maxBytes: Int): String?
    @JvmStatic external fun nativeFindDuplicates(dirPath: String, maxGroups: Int): String?
    @JvmStatic external fun nativeBatchRename(dirPath: String, findStr: String, replaceStr: String, prefix: String, suffix: String): String?
    @JvmStatic external fun nativeCreateZip(srcPath: String, dstZip: String): String?
    @JvmStatic external fun nativeExtractArchiveExtra(srcPath: String, dstDir: String): String?
    @JvmStatic external fun nativeDisasmArm64(filePath: String, offset: Long, maxInsns: Int): String?
    @JvmStatic external fun nativeDisasmArm32(filePath: String, offset: Long, maxInsns: Int): String?
    @JvmStatic external fun nativePatchFileBytes(filePath: String, offset: Long, hexBytes: String): String?
    @JvmStatic external fun nativeTranspileSmali(smaliText: String, targetLang: String): String?
    @JvmStatic external fun nativeCheckRoot(): String?
    @JvmStatic external fun nativeCloneApk(srcApk: String, oldPkg: String, newPkg: String, dstApk: String): String?
    @JvmStatic external fun nativeAuditApkProtection(apkPath: String): String?
    @JvmStatic external fun nativeCleanProtectedSplit(srcApk: String, dstApk: String): String?
    @JvmStatic external fun nativeParseLayoutHierarchy(xmlText: String): String?
    @JvmStatic external fun nativeFindLayoutNodeAt(xmlText: String, x: Int, y: Int): String?
    @JvmStatic external fun nativeLayoutStats(xmlText: String): String?

    fun hashAll(file: File): String? = if (isAvailable && file.isFile) runCatching { nativeHashAll(file.absolutePath) }.getOrNull() else null
    fun searchDir(dir: File, query: String, subfolders: Boolean = true, matchCase: Boolean = false, maxHits: Int = 500): String? =
        if (isAvailable && dir.isDirectory && query.isNotEmpty()) runCatching { nativeSearchDir(dir.absolutePath, query, subfolders, matchCase, maxHits) }.getOrNull() else null
    fun searchArchive(archive: File, query: String, maxHits: Int = 500): String? =
        if (isAvailable && archive.isFile && query.isNotEmpty()) runCatching { nativeSearchArchive(archive.absolutePath, query, true, false, maxHits) }.getOrNull() else null
    fun dirSize(dir: File): Long = if (isAvailable && dir.isDirectory) runCatching { nativeDirSize(dir.absolutePath) }.getOrDefault(-1L) else -1L
    fun extractZip(zip: File, dstDir: File): String? = if (isAvailable && zip.isFile) runCatching { nativeExtractZipToDir(zip.absolutePath, dstDir.absolutePath) }.getOrNull() else null
    fun mergeSplits(splits: List<File>, outApk: File): String? =
        if (isAvailable && splits.size >= 2) runCatching { nativeMergeSplitApksRaw(splits.joinToString("\n") { it.absolutePath }, outApk.absolutePath) }.getOrNull() else null
    fun zipAlign(src: File, dst: File): String? = if (isAvailable && src.isFile) runCatching { nativeZipAlignApk(src.absolutePath, dst.absolutePath) }.getOrNull() else null
    fun verifyApk(apk: File): String? = if (isAvailable && apk.isFile) runCatching { nativeVerifyApkSignature(apk.absolutePath) }.getOrNull() else null
    fun readManifest(apkOrXml: File): String? = if (isAvailable && apkOrXml.isFile) runCatching { nativeReadManifestQuick(apkOrXml.absolutePath) }.getOrNull() else null
    fun audit16Kb(apk: File): String? = if (isAvailable && apk.isFile) runCatching { nativeAuditApk16KbElf(apk.absolutePath) }.getOrNull() else null
    fun inspectElf(soFile: File): String? = if (isAvailable && soFile.isFile) runCatching { nativeInspectElf(soFile.absolutePath, 400, 350) }.getOrNull() else null
    fun scanDex(apkOrDex: File): String? = if (isAvailable && apkOrDex.isFile) runCatching { nativeScanApkDexSummary(apkOrDex.absolutePath, 20) }.getOrNull() else null
    fun indexDexClasses(apk: File, maxClasses: Int = 5000): String? = if (isAvailable && apk.isFile) runCatching { nativeIndexApkDexClasses(apk.absolutePath, maxClasses) }.getOrNull() else null
    fun scanEngines(apk: File): String? = if (isAvailable && apk.isFile) runCatching { nativeScanApkEngines(apk.absolutePath) }.getOrNull() else null
    fun dumpEngine(apk: File, engineId: String, outDir: File): String? = if (isAvailable && apk.isFile) runCatching { nativeDumpEngineToDir(apk.absolutePath, engineId, outDir.absolutePath) }.getOrNull() else null
    fun arscSummary(apkOrArsc: File): String? = if (isAvailable && apkOrArsc.isFile) runCatching { nativeReadArscSummary(apkOrArsc.absolutePath) }.getOrNull() else null
    fun arscDetails(arsc: File): String? = if (isAvailable && arsc.isFile) runCatching { nativeReadArscDetails(arsc.absolutePath) }.getOrNull() else null
    fun replaceArsc(arsc: File, find: String, replace: String, outFile: File): String? =
        if (isAvailable && arsc.isFile && find.isNotEmpty()) runCatching { nativeReplaceArscString(arsc.absolutePath, find, replace, outFile.absolutePath) }.getOrNull() else null
    fun decodeAxml(file: File): String? = if (isAvailable && file.isFile) runCatching { nativeDecodeAxml(file.absolutePath) }.getOrNull() else null
    fun encodeAxml(xml: String, outFile: File): String? = if (isAvailable) runCatching { nativeEncodeAxml(xml, outFile.absolutePath) }.getOrNull() else null
    fun disassembleSmali(dex: File, desc: String): String? = if (isAvailable && dex.isFile) runCatching { nativeDisassembleClassSmali(dex.absolutePath, desc) }.getOrNull() else null
    fun decompileJava(dex: File, desc: String): String? = if (isAvailable && dex.isFile) runCatching { nativeDecompileClassJava(dex.absolutePath, desc) }.getOrNull() else null
    fun assembleSmali(smali: String, outDex: File): String? = if (isAvailable) runCatching { nativeAssembleSmaliToDex(smali, outDex.absolutePath) }.getOrNull() else null
    fun diffFiles(left: File, right: File): String? = if (isAvailable && left.isFile && right.isFile) runCatching { nativeDiffFiles(left.absolutePath, right.absolutePath, 10000) }.getOrNull() else null
    fun hexDump(file: File, offset: Long = 0L, maxBytes: Int = 8192): String? =
        if (isAvailable && file.isFile) runCatching { nativeHexDump(file.absolutePath, offset, maxBytes) }.getOrNull() else null
    fun findDuplicates(dir: File, maxGroups: Int = 200): String? =
        if (isAvailable && dir.isDirectory) runCatching { nativeFindDuplicates(dir.absolutePath, maxGroups) }.getOrNull() else null
    fun batchRename(dir: File, find: String, replace: String, prefix: String, suffix: String): String? =
        if (isAvailable && dir.isDirectory) runCatching { nativeBatchRename(dir.absolutePath, find, replace, prefix, suffix) }.getOrNull() else null
    fun createZip(src: File, dstZip: File): String? =
        if (isAvailable && src.exists()) runCatching { nativeCreateZip(src.absolutePath, dstZip.absolutePath) }.getOrNull() else null
    fun extractExtraArchive(src: File, dstDir: File): String? =
        if (isAvailable && src.isFile) runCatching { nativeExtractArchiveExtra(src.absolutePath, dstDir.absolutePath) }.getOrNull() else null
    fun disasmArm64(file: File, offset: Long = 0L, maxInsns: Int = 256): String? =
        if (isAvailable && file.isFile) runCatching { nativeDisasmArm64(file.absolutePath, offset, maxInsns) }.getOrNull() else null
    fun disasmArm32(file: File, offset: Long = 0L, maxInsns: Int = 256): String? =
        if (isAvailable && file.isFile) runCatching { nativeDisasmArm32(file.absolutePath, offset, maxInsns) }.getOrNull() else null
    fun patchBytes(file: File, offset: Long, hexBytes: String): String? =
        if (isAvailable && file.isFile) runCatching { nativePatchFileBytes(file.absolutePath, offset, hexBytes) }.getOrNull() else null
    fun transpileSmali(smali: String, lang: String): String? =
        if (isAvailable && smali.isNotEmpty()) runCatching { nativeTranspileSmali(smali, lang) }.getOrNull() else null
    fun checkRoot(): String =
        if (isAvailable) runCatching { nativeCheckRoot() }.getOrNull() ?: "NON_ROOT_MODE" else "NON_ROOT_MODE"
    fun cloneApk(srcApk: File, oldPkg: String, newPkg: String, dstApk: File): String? =
        if (isAvailable && srcApk.isFile) runCatching { nativeCloneApk(srcApk.absolutePath, oldPkg, newPkg, dstApk.absolutePath) }.getOrNull() else null
    fun signApkAuto(srcApk: File, dstApk: File): String? =
        if (isAvailable && srcApk.isFile) runCatching { nativeSignApkAuto(srcApk.absolutePath, dstApk.absolutePath) }.getOrNull() else null
    fun auditApkProtection(apk: File): String? =
        if (isAvailable && apk.isFile) runCatching { nativeAuditApkProtection(apk.absolutePath) }.getOrNull() else null
    fun cleanProtectedSplit(srcApk: File, dstApk: File): String? =
        if (isAvailable && srcApk.isFile) runCatching { nativeCleanProtectedSplit(srcApk.absolutePath, dstApk.absolutePath) }.getOrNull() else null
    fun parseLayoutHierarchy(xml: String): String? =
        if (isAvailable && xml.isNotEmpty()) runCatching { nativeParseLayoutHierarchy(xml) }.getOrNull() else null
    fun findLayoutNodeAt(xml: String, x: Int, y: Int): String? =
        if (isAvailable && xml.isNotEmpty()) runCatching { nativeFindLayoutNodeAt(xml, x, y) }.getOrNull() else null
    fun layoutStats(xml: String): String? =
        if (isAvailable && xml.isNotEmpty()) runCatching { nativeLayoutStats(xml) }.getOrNull() else null
}
