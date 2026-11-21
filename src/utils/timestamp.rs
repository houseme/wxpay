//! 时间戳工具
//!
//! 提供获取和处理时间戳的功能，用于请求签名。

use jiff::Timestamp;

use crate::error::{WxPayError, WxPayResult};

/// 获取当前 Unix 时间戳（秒）
///
/// 返回当前 UTC 时间的 Unix 时间戳，用于请求签名中的 timestamp 字段。
///
/// # 示例
///
/// ```rust
/// use wxpay_rs::utils::get_timestamp;
///
/// let timestamp = get_timestamp();
/// assert!(timestamp > 0);
/// ```
pub fn get_timestamp() -> i64 {
    datetime_to_timestamp(&Timestamp::now())
}

/// 获取当前 Unix 时间戳（毫秒）
///
/// 返回当前 UTC 时间的 Unix 时间戳（毫秒精度）。
///
/// # 示例
///
/// ```rust
/// use wxpay_rs::utils::timestamp::get_timestamp_millis;
///
/// let timestamp = get_timestamp_millis();
/// assert!(timestamp > 0);
/// ```
pub fn get_timestamp_millis() -> i64 {
    Timestamp::now().as_millisecond()
}

/// 将时间戳转换为字符串
///
/// 将 Unix 时间戳（秒）转换为字符串格式，用于请求签名。
///
/// # 参数
///
/// * `timestamp` - Unix 时间戳（秒）
///
/// # 示例
///
/// ```rust
/// use wxpay_rs::utils::timestamp::timestamp_to_string;
///
/// let s = timestamp_to_string(1609459200);
/// assert_eq!(s, "1609459200");
/// ```
pub fn timestamp_to_string(timestamp: i64) -> String {
    timestamp.to_string()
}

/// 将字符串解析为时间戳
///
/// 将字符串格式的时间戳解析为 i64 类型。
///
/// # 参数
///
/// * `s` - 时间戳字符串
///
/// # 示例
///
/// ```rust
/// use wxpay_rs::utils::timestamp::parse_timestamp;
///
/// let timestamp = parse_timestamp("1609459200").unwrap();
/// assert_eq!(timestamp, 1609459200);
/// ```
pub fn parse_timestamp(s: &str) -> Result<i64, std::num::ParseIntError> {
    s.parse()
}

/// 将 Unix 时间戳（秒）转换为 [`Timestamp`]。
///
/// 超出 Jiff 可表示范围时返回 Unix 纪元。
///
/// # 参数
///
/// * `timestamp` - Unix 时间戳（秒）
///
/// # 示例
///
/// ```rust
/// use wxpay_rs::utils::timestamp::timestamp_to_datetime;
///
/// let dt = timestamp_to_datetime(1609459200);
/// assert_eq!(dt.to_string(), "2021-01-01T00:00:00Z");
/// ```
pub fn timestamp_to_datetime(timestamp: i64) -> Timestamp {
    Timestamp::from_second(timestamp).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// 将 [`Timestamp`] 转换为 Unix 时间戳（秒）。
///
/// 对不足一秒的部分向下取整。
///
/// # 参数
///
/// * `dt` - Jiff 时间点
///
/// # 示例
///
/// ```rust
/// use jiff::Timestamp;
/// use wxpay_rs::utils::timestamp::datetime_to_timestamp;
///
/// let dt = Timestamp::now();
/// let timestamp = datetime_to_timestamp(&dt);
/// assert!(timestamp > 0);
/// ```
pub fn datetime_to_timestamp(dt: &Timestamp) -> i64 {
    // Jiff truncates fractional seconds toward zero, including before the epoch.
    dt.as_second() - i64::from(dt.subsec_nanosecond() < 0)
}

pub(crate) fn parse_rfc3339(value: &str) -> WxPayResult<Timestamp> {
    // Jiff also parses Temporal syntax. Keep the narrower wire format here.
    let invalid = || WxPayError::InternalError("时间解析错误：预期 RFC3339 日期时间".into());
    let (date_time, suffix) = value.split_at_checked(19).ok_or_else(invalid)?;
    let date_time = date_time.as_bytes();
    if date_time[4] != b'-'
        || date_time[7] != b'-'
        || !matches!(date_time[10], b'T' | b't' | b' ')
        || date_time[13] != b':'
        || date_time[16] != b':'
    {
        return Err(invalid());
    }

    let offset = if let Some(fraction) = suffix.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err(invalid());
        }
        &fraction[digits..]
    } else {
        suffix
    };
    match offset.as_bytes() {
        [b'Z' | b'z'] => {}
        [b'+' | b'-', h1, h2, b':', _, _] if [*h1, *h2] <= *b"23" => {}
        _ => return Err(invalid()),
    }

    // RFC3339 permits more than nine fractional digits. Retain nanosecond precision.
    const NANOSECOND_END: usize = 19 + 1 + 9;
    if value.len() - offset.len() > NANOSECOND_END {
        return Ok(format!("{}{offset}", &value[..NANOSECOND_END]).parse()?);
    }
    Ok(value.parse()?)
}

/// 检查时间戳是否在有效范围内
///
/// 检查时间戳是否在当前时间的前后指定秒数内。
///
/// # 参数
///
/// * `timestamp` - 要检查的时间戳
/// * `tolerance_seconds` - 容差秒数
///
/// # 示例
///
/// ```rust
/// use wxpay_rs::utils::timestamp::{get_timestamp, is_timestamp_valid};
///
/// let now = get_timestamp();
/// assert!(is_timestamp_valid(now, 300)); // 5 分钟内有效
/// assert!(!is_timestamp_valid(0, 300)); // 1970 年无效
/// ```
pub fn is_timestamp_valid(timestamp: i64, tolerance_seconds: i64) -> bool {
    let now = get_timestamp();
    tolerance_seconds >= 0 && now.abs_diff(timestamp) <= tolerance_seconds as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_extremes_and_negative_tolerance_are_rejected() {
        assert!(!is_timestamp_valid(i64::MIN, 300));
        assert!(!is_timestamp_valid(i64::MAX, 300));
        assert!(!is_timestamp_valid(get_timestamp(), -1));
        assert!(!is_timestamp_valid(i64::MIN, i64::MAX));
    }

    #[test]
    fn test_get_timestamp() {
        let timestamp = get_timestamp();
        assert!(timestamp > 0);
        assert!(timestamp > 1600000000); // 2020 年之后
    }

    #[test]
    fn test_get_timestamp_millis() {
        let timestamp = get_timestamp_millis();
        assert!(timestamp > 0);
        assert!(timestamp > 1600000000000); // 2020 年之后（毫秒）
    }

    #[test]
    fn test_timestamp_to_string() {
        let s = timestamp_to_string(1609459200);
        assert_eq!(s, "1609459200");
    }

    #[test]
    fn test_parse_timestamp() {
        let timestamp = parse_timestamp("1609459200").unwrap();
        assert_eq!(timestamp, 1609459200);

        let result = parse_timestamp("invalid");
        assert!(result.is_err());
    }

    #[test]
    fn test_timestamp_to_datetime() {
        let dt = timestamp_to_datetime(1609459200);
        assert_eq!(dt.to_string(), "2021-01-01T00:00:00Z");
        assert_eq!(timestamp_to_datetime(i64::MAX), Timestamp::UNIX_EPOCH);
        assert_eq!(timestamp_to_datetime(i64::MIN), Timestamp::UNIX_EPOCH);
    }

    #[test]
    fn test_datetime_to_timestamp() {
        let dt = timestamp_to_datetime(1609459200);
        let timestamp = datetime_to_timestamp(&dt);
        assert_eq!(timestamp, 1609459200);
        assert_eq!(
            datetime_to_timestamp(&Timestamp::from_millisecond(-1).unwrap()),
            -1
        );
    }

    #[test]
    fn test_is_timestamp_valid() {
        let now = get_timestamp();
        assert!(is_timestamp_valid(now, 300));
        assert!(is_timestamp_valid(now - 299, 300));
        assert!(!is_timestamp_valid(now - 301, 300));
        assert!(!is_timestamp_valid(0, 300));
    }
}
