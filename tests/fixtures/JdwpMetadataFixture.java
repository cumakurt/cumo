// SPDX-License-Identifier: AGPL-3.0-only
/** A live application whose debug endpoint is used only for metadata requests. */
class JdwpMetadataFixture {
    public static void main(String[] args) throws Exception {
        System.out.println("APPLICATION_READY");
        System.out.flush();
        System.in.read();
    }
}
