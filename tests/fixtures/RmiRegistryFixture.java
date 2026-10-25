// SPDX-License-Identifier: AGPL-3.0-only
// Local protocol fixture only; no arbitrary application methods or remote targets.
import java.io.*;
import java.net.*;
import java.rmi.registry.*;
import java.rmi.server.*;
import java.util.concurrent.atomic.AtomicInteger;
public class RmiRegistryFixture {
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("serialize")) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            bytes.write(0x51);
            ObjectOutputStream out = new ObjectOutputStream(bytes) {
                protected void annotateClass(Class<?> type) throws IOException { writeObject(null); }
            };
            out.writeByte(1); out.writeInt(0x11223344);
            out.writeLong(0x1122334455667788L); out.writeShort(0x1234);
            String repeated = "service/main";
            out.writeObject(new String[]{repeated, "unicode/\ud83d\ude80", repeated, "https://PRIVATE.invalid/PRIVATE"});
            out.flush();
            System.out.println(java.util.HexFormat.of().formatHex(bytes.toByteArray()));
            return;
        }
        AtomicInteger port = new AtomicInteger();
        Registry registry = LocateRegistry.createRegistry(0, null, requested -> {
            ServerSocket socket = new ServerSocket(requested, 8, InetAddress.getByName("127.0.0.1"));
            port.set(socket.getLocalPort()); return socket;
        });
        registry.bind("service/main", registry);
        registry.bind("unicode/\ud83d\ude80", registry);
        registry.bind("https://PRIVATE.invalid/PRIVATE", registry);
        System.out.println(port.get()); System.out.flush();
        try { System.in.read(); }
        finally { UnicastRemoteObject.unexportObject(registry, true); }
    }
}
