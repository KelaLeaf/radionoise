import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

public final class LoopbackSmoke {
    public static void main(String[] args) throws Throwable {
        if (args.length != 2) {
            System.err.println("用法: LoopbackSmoke <libradionoise_host_ffi.so> <radionoise_core.wasm>");
            System.exit(2);
        }
        Linker linker = Linker.nativeLinker();
        SymbolLookup lookup = SymbolLookup.libraryLookup(Path.of(args[0]), Arena.global());
        MethodHandle selftest = linker.downcallHandle(
                lookup.find("rn_loopback_selftest").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment path = arena.allocateFrom(args[1]);
            int rc = (int) selftest.invokeExact(path);
            System.out.println("rn_loopback_selftest -> " + rc);
            if (rc != 0) {
                System.exit(1);
            }
        }
    }
}
