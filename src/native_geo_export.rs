// SPDX-License-Identifier: AGPL-3.0-only
//! Offline KML export of explicitly supplied coordinates. No geolocation lookup.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

pub const BEHAVIOR: &str = "ip-geolocation-map-kml";
pub const ENTRYPOINT: &str = "POST /api/native/geolocation-kml";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub values: String,
}
#[derive(Serialize)]
pub struct Export {
    pub filename: &'static str,
    pub content_type: &'static str,
    pub kml: String,
    pub points: usize,
    pub duplicates: usize,
    pub network_requests: usize,
    pub task_created: bool,
    pub limitations: Vec<&'static str>,
}
#[derive(PartialEq)]
struct Point {
    latitude: f64,
    longitude: f64,
    label: String,
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn unicast(address: IpAddr) -> bool {
    !address.is_multicast()
        && !address.is_unspecified()
        && !matches!(address,IpAddr::V4(ip) if ip.is_broadcast())
}
fn coordinate(value: &str, limit: f64) -> Result<f64, String> {
    if value.len() > 32 {
        return Err("Coordinate values exceed the input limit".into());
    }
    let number = value
        .parse::<f64>()
        .map_err(|_| "Coordinates must be finite decimal latitude and longitude values")?;
    if !number.is_finite() || number.abs() > limit {
        return Err("Latitude must be within -90..90 and longitude within -180..180".into());
    }
    Ok(if number == 0.0 { 0.0 } else { number })
}
pub fn render(request: Request) -> Result<Export, String> {
    if request.values.len() > 131072 {
        return Err("Location map input exceeds 128 KiB".into());
    }
    let mut points = BTreeMap::new();
    let mut duplicates = 0;
    let mut lines = 0;
    for line in request
        .values
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        lines += 1;
        if lines > 512 {
            return Err("Location maps accept at most 512 explicit records".into());
        }
        let fields: Vec<_> = line.splitn(4, ',').map(str::trim).collect();
        if fields.len() < 3 {
            return Err("Use one IP, latitude, longitude, optional label record per line".into());
        }
        let address: IpAddr = fields[0].parse().map_err(
            |_| "Location records require literal unicast IP addresses, without DNS or URLs",
        )?;
        if !unicast(address) {
            return Err("Location records require unicast IP addresses".into());
        }
        let label = fields
            .get(3)
            .copied()
            .filter(|label| !label.is_empty())
            .map_or_else(|| address.to_string(), str::to_owned);
        if label.len() > 240
            || label
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '\u{fffe}' | '\u{ffff}'))
        {
            return Err("Location labels require at most 240 UTF-8 bytes without controls".into());
        }
        let point = Point {
            latitude: coordinate(fields[1], 90.0)?,
            longitude: coordinate(fields[2], 180.0)?,
            label,
        };
        if let Some(previous) = points.get(&address) {
            if previous != &point {
                return Err("Conflicting coordinates or labels for the same IP address".into());
            }
            duplicates += 1;
        } else {
            points.insert(address, point);
        }
    }
    if points.is_empty() {
        return Err("Provide at least one IP and coordinate record".into());
    }
    let mut kml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document><name>Cumo supplied locations</name>\n",
    );
    for (address, point) in &points {
        kml.push_str(&format!("<Placemark><name>{}</name><description>{address}; operator-supplied coordinates, unverified</description><Point><coordinates>{},{},0</coordinates></Point></Placemark>\n",escape(&point.label),point.longitude,point.latitude));
    }
    kml.push_str("</Document></kml>\n");
    Ok(Export {
        filename: "cumo-locations.kml",
        content_type: "application/vnd.google-earth.kml+xml",
        kml,
        points: points.len(),
        duplicates,
        network_requests: 0,
        task_created: false,
        limitations: vec![
            "Coordinates are explicitly supplied and unverified; no geolocation or reachability is inferred",
            "No DNS, external map provider, network request, server-side file write, scan task or target expansion",
        ],
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request(values: &str) -> Request {
        Request {
            values: values.into(),
        }
    }
    #[test]
    fn kml_has_correct_axis_order_namespace_escaping_and_no_external_references() {
        let output = render(request(
            "192.0.2.5,41.01,28.97,Office <A>&\"'\n2001:db8::1,-90,-180",
        ))
        .unwrap();
        assert_eq!(output.points, 2);
        assert_eq!(output.network_requests, 0);
        assert!(!output.task_created);
        assert!(
            output
                .kml
                .contains("<coordinates>28.97,41.01,0</coordinates>")
        );
        assert!(output.kml.contains("Office &lt;A&gt;&amp;&quot;&apos;"));
        let tree = crate::native_xml::parse(output.kml.as_bytes()).unwrap();
        assert_eq!(tree.name, "kml");
        assert_eq!(tree.uri, "http://www.opengis.net/kml/2.2");
        assert!(!output.kml.contains("<!") && !output.kml.contains("<href>"));
    }
    #[test]
    fn normalizes_addresses_deduplicates_and_rejects_conflicting_locations() {
        let output = render(request(
            "2001:db8::1,-0,0,Office\n2001:0db8:0:0:0:0:0:1,0,-0,Office",
        ))
        .unwrap();
        assert_eq!(output.points, 1);
        assert_eq!(output.duplicates, 1);
        assert!(output.kml.contains("<coordinates>0,0,0</coordinates>"));
        assert!(render(request("192.0.2.1,1,2\n192.0.2.1,2,3")).is_err());
    }
    #[test]
    fn rejects_nonfinite_out_of_range_dns_urls_multicast_and_bad_labels() {
        for value in [
            "",
            "example.test,1,2",
            "http://192.0.2.1,1,2",
            "0.0.0.0,1,2",
            "224.0.0.1,1,2",
            "255.255.255.255,1,2",
            "ff02::1,1,2",
            "::,1,2",
            "192.0.2.1,NaN,2",
            "192.0.2.1,1,inf",
            "192.0.2.1,91,1",
            "192.0.2.1,0,-181",
            "192.0.2.1,1",
            "192.0.2.1,0,0,bad\0label",
        ] {
            assert!(render(request(value)).is_err(), "{value:?}");
        }
        assert!(render(request(&format!("192.0.2.1,0,0,{}", "İ".repeat(121)))).is_err());
        assert!(
            serde_json::from_str::<Request>(r#"{"values":"192.0.2.1,0,0","path":"/tmp/output"}"#)
                .is_err()
        );
    }
    #[test]
    fn bounds_records_and_bytes_before_building_an_export() {
        assert!(render(request(&"192.0.2.1,0,0\n".repeat(513))).is_err());
        assert!(render(request(&"x".repeat(131073))).is_err());
        let output = render(request(&"192.0.2.1,0,0\n".repeat(512))).unwrap();
        assert_eq!(output.points, 1);
        assert_eq!(output.duplicates, 511);
    }
}
