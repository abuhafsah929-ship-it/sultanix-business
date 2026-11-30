import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Box,
  CircleDollarSign,
  ShoppingBag,
  UsersRound,
} from 'lucide-react'
import { formatCompactNumber, formatCurrency } from '../../lib/format'
import { dashboardMetrics, orderBreakdown, recentOrders, revenueTrend, topProducts } from './data'

const metricIcons = {
  sales: CircleDollarSign,
  orders: ShoppingBag,
  customers: UsersRound,
  stock: Box,
} as const

export function DashboardView() {
  return (
    <div className="dashboard-page">
      <div className="sample-data-note" role="note">
        <span className="sample-note-dot" />
        <span><strong>Sample workspace</strong><span className="sample-note-separator">·</span> Illustrative figures only — not scoped to the selected business or branch</span>
      </div>

      <section className="page-heading">
        <div>
          <p className="eyebrow">MONDAY, NOVEMBER 30, 2026</p>
          <h1>Your business, at a glance.</h1>
          <p className="page-subtitle">A calm view of what’s moving across your workspace.</p>
        </div>
        <button className="period-button" disabled title="Date filters are not connected in this foundation">
          Last 7 days <span className="period-chevron">⌄</span>
        </button>
      </section>

      <section className="metric-grid" aria-label="Sample business metrics">
        {dashboardMetrics.map((metric, index) => {
          const MetricIcon = metricIcons[metric.icon]
          const isImprovement = metric.icon === 'stock' && metric.change < 0
          return (
            <article className="metric-card" key={metric.label}>
              <div className="metric-topline">
                <span className={`metric-icon metric-icon-${metric.icon}`}><MetricIcon size={18} strokeWidth={1.8} /></span>
                <span className={`metric-change${isImprovement ? ' is-good-down' : ''}`}>
                  {isImprovement ? <ArrowDownRight size={14} /> : <ArrowUpRight size={14} />}
                  {Math.abs(metric.change)}%
                </span>
              </div>
              <p className="metric-label">{metric.label}</p>
              <div className="metric-value">{metric.display === 'currency' ? formatCurrency(metric.value) : formatCompactNumber(metric.value)}</div>
              <p className="metric-comparison">{metric.comparison}</p>
              <span className={`metric-index metric-index-${index + 1}`} aria-hidden="true" />
            </article>
          )
        })}
      </section>

      <section className="insight-grid" aria-label="Sample performance insights">
        <article className="panel revenue-panel">
          <div className="panel-header">
            <div>
              <p className="panel-kicker">REVENUE OVERVIEW</p>
              <div className="panel-title-row"><h2>Sales trend</h2><span className="chart-legend"><i /> This week</span></div>
            </div>
            <button className="panel-more" aria-label="Sales trend information" title="Illustrative weekly trend; no live data connection"><span>•••</span></button>
          </div>
          <div className="revenue-summary"><strong>{formatCurrency(4829000)}</strong><span className="revenue-change"><ArrowUpRight size={15} /> 12.8%</span><span className="revenue-period">compared with last week</span></div>
          <RevenueChart />
          <div className="chart-footnote"><span>MON 24</span><span>TUE 25</span><span>WED 26</span><span>THU 27</span><span>FRI 28</span><span>SAT 29</span><span>SUN 30</span></div>
        </article>

        <article className="panel orders-panel">
          <div className="panel-header">
            <div>
              <p className="panel-kicker">ORDER HEALTH</p>
              <h2>Order status</h2>
            </div>
            <button className="panel-more" aria-label="Order status information" title="Illustrative order status; no live data connection"><span>•••</span></button>
          </div>
          <div className="order-chart-wrap">
            <OrderDonut />
            <div className="donut-center"><strong>382</strong><span>total orders</span></div>
          </div>
          <div className="order-legend">
            {orderBreakdown.map((item) => (
              <div className="order-legend-row" key={item.label}>
                <span className="legend-label"><i style={{ backgroundColor: item.color }} />{item.label}</span>
                <strong>{item.value}</strong>
                <span className="legend-percent">{Math.round((item.value / 382) * 100)}%</span>
              </div>
            ))}
          </div>
        </article>
      </section>

      <section className="bottom-grid" aria-label="Sample products and recent orders">
        <article className="panel products-panel">
          <div className="panel-header panel-header-spaced">
            <div><p className="panel-kicker">PRODUCT PERFORMANCE</p><h2>Top products</h2></div>
            <span className="subtle-period">This week</span>
          </div>
          <div className="product-list">
            {topProducts.map((product, index) => (
              <div className="product-row" key={product.name}>
                <span className={`product-art product-art-${product.color}`}><span>{product.initials}</span></span>
                <div className="product-copy"><strong>{product.name}</strong><span>{product.category}</span></div>
                <div className="product-units"><strong>{product.units}</strong><span>units</span></div>
                <div className="product-revenue"><strong>{formatCurrency(product.revenue)}</strong><span>revenue</span></div>
                <span className={`product-rank rank-${index + 1}`}>0{index + 1}</span>
              </div>
            ))}
          </div>
          <button className="text-link" disabled title="Product reports are not connected yet">View product report <ArrowRight size={15} /></button>
        </article>

        <article className="panel recent-panel">
          <div className="panel-header panel-header-spaced">
            <div><p className="panel-kicker">LATEST ACTIVITY</p><h2>Recent orders</h2></div>
            <button className="text-link compact-link" disabled title="Order management is not connected yet">View all <ArrowRight size={15} /></button>
          </div>
          <div className="orders-table-wrap">
            <table className="orders-table">
              <thead><tr><th>ORDER</th><th>CUSTOMER</th><th>AMOUNT</th><th>STATUS</th></tr></thead>
              <tbody>
                {recentOrders.map((order) => (
                  <tr key={order.reference}>
                    <td><strong className="order-reference">{order.reference}</strong><span className="order-date">{order.date}</span></td>
                    <td>{order.customer}</td>
                    <td className="order-amount">{formatCurrency(order.amount)}</td>
                    <td><span className={`status-pill status-${order.status.toLowerCase()}`}><i />{order.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>
      </section>

      <footer className="dashboard-footer"><span>Illustrative data · NGN · en-NG</span><span>Designed for a more considered way to work.</span></footer>
    </div>
  )
}

function RevenueChart() {
  const width = 700
  const height = 160
  const horizontalPadding = 8
  const verticalPadding = 12
  const values = revenueTrend.map((point) => point.amount)
  const min = 0
  const max = 80
  const points = values.map((value, index) => {
    const x = horizontalPadding + (index * (width - horizontalPadding * 2)) / (values.length - 1)
    const y = height - verticalPadding - ((value - min) / (max - min)) * (height - verticalPadding * 2)
    return `${x},${y}`
  })
  const pointList = points.join(' ')
  const firstX = horizontalPadding
  const lastX = width - horizontalPadding
  const baseline = height - verticalPadding
  const areaPath = `M ${firstX},${baseline} L ${pointList.replaceAll(' ', ' L ')} L ${lastX},${baseline} Z`

  return (
    <div className="chart-container">
      <div className="chart-y-labels"><span>₦6m</span><span>₦4m</span><span>₦2m</span><span>₦0</span></div>
      <svg className="revenue-chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Illustrative weekly sales trend, rising overall from Monday through Sunday">
        <defs><linearGradient id="salesFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#c6a45c" stopOpacity=".22" /><stop offset="100%" stopColor="#c6a45c" stopOpacity="0" /></linearGradient></defs>
        {[.12, .37, .62, .87].map((line) => <line key={line} x1="0" x2={width} y1={height * line} y2={height * line} className="chart-gridline" />)}
        <path d={areaPath} fill="url(#salesFill)" />
        <polyline points={pointList} fill="none" className="chart-line" />
        {points.map((point, index) => {
          const [cx, cy] = point.split(',')
          return <circle key={index} cx={cx} cy={cy} r={index === points.length - 1 ? 5 : 3.5} className="chart-point" />
        })}
      </svg>
      <div className="chart-y-labels chart-y-labels-right"><span>₦6m</span><span>₦4m</span><span>₦2m</span><span>₦0</span></div>
    </div>
  )
}

function OrderDonut() {
  const circumference = 2 * Math.PI * 39
  let offset = 0
  return (
    <svg className="order-donut" viewBox="0 0 104 104" role="img" aria-label="Illustrative order status breakdown: 248 completed, 86 processing, and 48 cancelled">
      <circle cx="52" cy="52" r="39" fill="none" stroke="#eef1f4" strokeWidth="11" />
      {orderBreakdown.map((item) => {
        const portion = item.value / 382
        const segment = portion * circumference
        const circle = <circle key={item.label} cx="52" cy="52" r="39" fill="none" stroke={item.color} strokeWidth="11" strokeDasharray={`${segment} ${circumference - segment}`} strokeDashoffset={-offset} transform="rotate(-90 52 52)" strokeLinecap="round" />
        offset += segment
        return circle
      })}
    </svg>
  )
}
