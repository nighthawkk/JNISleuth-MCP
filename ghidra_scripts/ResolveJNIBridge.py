# ResolveJNIBridge.py - Ghidra Headless Script for JNISleuth-MCP
# @category JNI
# @author JNISleuth-MCP
"""Ghidra headless postScript that applies JNIEnv*, JavaVM*, JNINativeMethod, and recovered signatures."""

import json
import sys

try:
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.program.model.data import (
        CategoryPath,
        CharDataType,
        DataUtilities,
        DoubleDataType,
        FloatDataType,
        FunctionDefinitionDataType,
        IntegerDataType,
        LongLongDataType,
        ParameterDefinitionImpl,
        PointerDataType,
        ShortDataType,
        StructureDataType,
        TypedefDataType,
        UnsignedCharDataType,
        UnsignedShortDataType,
        VoidDataType,
    )
    from ghidra.program.model.listing import ParameterImpl
    from ghidra.program.model.symbol import SourceType

    IN_GHIDRA = True
except ImportError:
    IN_GHIDRA = False


def build_jni_datatypes(dtm, type_spec=None):
    """Creates /JNI category typedefs, JNINativeMethod, full 233-slot JNINativeInterface_, JNIEnv*, and JavaVM* in Ghidra."""
    cat = CategoryPath("/JNI")
    ptr_size = dtm.getDataOrganization().getPointerSize()

    void_ptr = PointerDataType(VoidDataType.dataType, ptr_size)
    char_ptr = PointerDataType(CharDataType.dataType, ptr_size)

    primitives = {
        "void": VoidDataType.dataType,
        "jboolean": TypedefDataType(cat, "jboolean", UnsignedCharDataType.dataType),
        "jbyte": TypedefDataType(cat, "jbyte", CharDataType.dataType),
        "jchar": TypedefDataType(cat, "jchar", UnsignedShortDataType.dataType),
        "jshort": TypedefDataType(cat, "jshort", ShortDataType.dataType),
        "jint": TypedefDataType(cat, "jint", IntegerDataType.dataType),
        "jsize": TypedefDataType(cat, "jsize", IntegerDataType.dataType),
        "jlong": TypedefDataType(cat, "jlong", LongLongDataType.dataType),
        "jfloat": TypedefDataType(cat, "jfloat", FloatDataType.dataType),
        "jdouble": TypedefDataType(cat, "jdouble", DoubleDataType.dataType),
    }
    for handle_name in (
        "jobject",
        "jclass",
        "jstring",
        "jarray",
        "jobjectArray",
        "jbooleanArray",
        "jbyteArray",
        "jcharArray",
        "jshortArray",
        "jintArray",
        "jlongArray",
        "jfloatArray",
        "jdoubleArray",
        "jthrowable",
        "jweak",
        "jfieldID",
        "jmethodID",
        "va_list",
        "jvalue",
    ):
        primitives[handle_name] = TypedefDataType(cat, handle_name, void_ptr)

    resolved_types = {}
    for k, dt in primitives.items():
        resolved_types[k] = dtm.resolve(dt, None)

    # Create JNINativeMethod struct (name, signature, fnPtr)
    native_method_struct = StructureDataType(cat, "JNINativeMethod", 0)
    native_method_struct.add(char_ptr, ptr_size, "name", "Java method name")
    native_method_struct.add(char_ptr, ptr_size, "signature", "JNI method descriptor")
    native_method_struct.add(void_ptr, ptr_size, "fnPtr", "Native function pointer")
    resolved_types["JNINativeMethod"] = dtm.resolve(native_method_struct, None)

    # Populate all 233 JNINativeInterface_ vtable slots so (*env)->GetStringUTFChars resolves in decompiler
    structs_spec = (type_spec or {}).get("structs", {})
    native_iface_entries = structs_spec.get("JNINativeInterface_", [])
    jni_iface = StructureDataType(cat, "JNINativeInterface_", 0)
    if native_iface_entries:
        for entry in native_iface_entries:
            slot_name = entry.get("name", "reserved")
            proto_str = entry.get("prototype", "")
            if slot_name.startswith("reserved"):
                jni_iface.add(void_ptr, ptr_size, slot_name, proto_str)
            else:
                fn_def = FunctionDefinitionDataType(cat, "pfn_" + slot_name)
                fn_def.setReturnType(void_ptr)
                fn_ptr_dt = PointerDataType(fn_def, ptr_size)
                jni_iface.add(fn_ptr_dt, ptr_size, slot_name, proto_str)
    else:
        for idx in range(233):
            jni_iface.add(void_ptr, ptr_size, "slot_%d" % idx, "JNIEnv vtable slot %d" % idx)

    resolved_iface = dtm.resolve(jni_iface, None)
    jni_env_typedef = TypedefDataType(
        cat, "JNIEnv", PointerDataType(resolved_iface, ptr_size)
    )
    resolved_jni_env = dtm.resolve(jni_env_typedef, None)
    resolved_types["JNIEnv"] = resolved_jni_env
    resolved_types["JNIEnv *"] = dtm.resolve(
        PointerDataType(resolved_jni_env, ptr_size), None
    )

    # Populate JNIInvokeInterface_ (JavaVM*) vtable slots
    invoke_entries = structs_spec.get("JNIInvokeInterface_", [])
    invoke_iface = StructureDataType(cat, "JNIInvokeInterface_", 0)
    if invoke_entries:
        for entry in invoke_entries:
            slot_name = entry.get("name", "reserved")
            proto_str = entry.get("prototype", "")
            if slot_name.startswith("reserved"):
                invoke_iface.add(void_ptr, ptr_size, slot_name, proto_str)
            else:
                fn_def = FunctionDefinitionDataType(cat, "pfn_vm_" + slot_name)
                fn_def.setReturnType(resolved_types["jint"])
                invoke_iface.add(PointerDataType(fn_def, ptr_size), ptr_size, slot_name, proto_str)
    else:
        for idx in range(8):
            invoke_iface.add(void_ptr, ptr_size, "vm_slot_%d" % idx, "JavaVM vtable slot %d" % idx)

    resolved_invoke = dtm.resolve(invoke_iface, None)
    javavm_typedef = TypedefDataType(
        cat, "JavaVM", PointerDataType(resolved_invoke, ptr_size)
    )
    resolved_javavm = dtm.resolve(javavm_typedef, None)
    resolved_types["JavaVM"] = resolved_javavm
    resolved_types["JavaVM *"] = dtm.resolve(
        PointerDataType(resolved_javavm, ptr_size), None
    )

    return resolved_types


def apply_jnisleuth_manifest(manifest_path):
    """Applies a JNISleuth JSON manifest inside an active Ghidra headless session."""
    with open(manifest_path, "r") as f:
        manifest = json.load(f)

    if not IN_GHIDRA:
        native_slots = len(
            manifest.get("types", {}).get("structs", {}).get("JNINativeInterface_", [])
        )
        return {
            "applied": False,
            "reason": "Not running inside Ghidra JVM",
            "functions": len(manifest.get("functions", [])),
            "jni_vtable_slots": native_slots,
        }

    dtm = currentProgram.getDataTypeManager()
    fm = currentProgram.getFunctionManager()
    image_base = currentProgram.getImageBase()

    tx_id = currentProgram.startTransaction("JNISleuth Type & Signature Sync")
    applied_funcs = 0
    try:
        types = build_jni_datatypes(dtm, type_spec=manifest.get("types"))
        for fn_entry in manifest.get("functions", []):
            off_int = int(fn_entry.get("fn_offset_int", 0))
            c_name = fn_entry.get("c_function_name", "Java_unknown")
            addr = image_base.add(off_int)

            func = fm.getFunctionAt(addr)
            if func is None:
                cmd = CreateFunctionCmd(addr)
                cmd.applyTo(currentProgram)
                func = fm.getFunctionAt(addr)
            if func is None:
                continue

            func.setName(c_name, SourceType.USER_DEFINED)
            params = []
            for p_spec in fn_entry.get("c_parameters", []):
                p_type_name = p_spec.get("type", "jobject")
                p_name = p_spec.get("name", "arg")
                dt = types.get(p_type_name, types.get("jobject"))
                params.append(ParameterImpl(p_name, dt, currentProgram))

            if params:
                func.replaceParameters(
                    func.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    True,
                    SourceType.USER_DEFINED,
                    params,
                )
            applied_funcs += 1
    finally:
        currentProgram.endTransaction(tx_id, True)
    return {
        "applied": True,
        "functions": applied_funcs,
        "jni_vtable_slots": len(
            manifest.get("types", {}).get("structs", {}).get("JNINativeInterface_", [])
        ),
    }


if __name__ == "__main__":
    if IN_GHIDRA:
        args = getScriptArgs()
        if len(args) >= 1:
            apply_jnisleuth_manifest(args[0])
    elif len(sys.argv) >= 2:
        apply_jnisleuth_manifest(sys.argv[1])
