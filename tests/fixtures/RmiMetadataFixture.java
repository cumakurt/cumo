// SPDX-License-Identifier: AGPL-3.0-only
// Independent local Java serializer fixture; no remote method is invoked.
import java.io.*;
import java.net.*;
import java.rmi.*;
import java.rmi.registry.*;
import java.rmi.server.*;
public class RmiMetadataFixture {
    public interface Sample extends Remote { void unused() throws RemoteException; }
    public static class Implementation implements Sample { public void unused() {} }
    static void print(Remote object) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(); bytes.write(0x51);
        ObjectOutputStream out = new ObjectOutputStream(bytes) {
            protected void annotateClass(Class<?> type) throws IOException { writeObject("https://example.invalid/classes/"); }
            protected void annotateProxyClass(Class<?> type) throws IOException { writeObject("https://example.invalid/classes/"); }
        };
        out.writeByte(1); out.writeInt(0x11223344); out.writeLong(0x1122334455667788L); out.writeShort(0x1234);
        out.writeObject(object); out.flush();
        System.out.println(java.util.HexFormat.of().formatHex(bytes.toByteArray()));
    }
    public static void main(String[] args) throws Exception {
        System.setProperty("java.rmi.server.hostname", "192.0.2.44");
        Registry registry = LocateRegistry.createRegistry(0, null, requested -> new ServerSocket(requested, 8, InetAddress.getLoopbackAddress()));
        Implementation implementation = new Implementation();
        Remote proxy = UnicastRemoteObject.exportObject(implementation, 0, null, requested -> new ServerSocket(requested, 8, InetAddress.getLoopbackAddress()));
        try { print(RemoteObject.toStub(registry)); print(proxy); }
        finally { UnicastRemoteObject.unexportObject(implementation, true); UnicastRemoteObject.unexportObject(registry, true); }
    }
}
