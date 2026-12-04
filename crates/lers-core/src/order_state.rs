use lers_proto::OrderStatus;

use crate::sealed::Sealed;

/// State marker for [`OrderFlow`](crate::OrderFlow).
#[diagnostic::on_unimplemented(
    message = "`{Self}` 不是 `OrderFlow` 的状态 / `{Self}` is not an `OrderFlow` state",
    label = "这里需要订单状态标记 / an order state marker is required here",
    note = "订单状态依次为 `Pending` → `Ready` → `Processing` → `Valid`，只能由 lers-core 转换得到 / order states advance `Pending` → `Ready` → `Processing` → `Valid` and are produced only by lers-core"
)]
pub trait OrderState: Sealed {
    /// RFC 8555 order status that this marker represents.
    const STATUS: OrderStatus;
}

/// Waiting for authorizations to complete.
///
/// Allows reading authorizations, responding to challenges and refreshing the order.
#[derive(Debug)]
pub enum Pending {}

/// All authorizations are valid.
///
/// Allows submitting the CSR.
#[derive(Debug)]
pub enum Ready {}

/// The CA is issuing the certificate.
///
/// Allows only refreshing the order.
#[derive(Debug)]
pub enum Processing {}

/// The certificate has been issued.
///
/// Allows downloading the certificate chain.
#[derive(Debug)]
pub enum Valid {}

impl Sealed for Pending {}
impl Sealed for Ready {}
impl Sealed for Processing {}
impl Sealed for Valid {}

impl OrderState for Pending {
    const STATUS: OrderStatus = OrderStatus::Pending;
}

impl OrderState for Ready {
    const STATUS: OrderStatus = OrderStatus::Ready;
}

impl OrderState for Processing {
    const STATUS: OrderStatus = OrderStatus::Processing;
}

impl OrderState for Valid {
    const STATUS: OrderStatus = OrderStatus::Valid;
}
