pub fn exercise(b: &[u8]) {
    cert_fuzz::report("sarif@2.1.0",b,Some(b"source='yaml'\ndialect='sarif@2.1.0'\nrows='$.findings'\n[fields]\nrule='id:string'\nlevel='level:string'\n"))
}
