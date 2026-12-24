// QR codes: a button with data-exchange asks for one, shows it, and waits until the wallet is done.
let current

async function start(button) {
  const box = document.querySelector('[data-code]')
  const [qr, text, link] = ['[data-qr]', '[data-text]', '[data-link-row]'].map((s) => box.querySelector(s))
  const run = (current = {})
  const say = (words) => { text.textContent = words }
  const fail = (words) => {
    if (run !== current) return
    qr.replaceChildren()
    link.hidden = true
    say(words)
    button.disabled = false
  }
  document.querySelectorAll('[data-exchange]').forEach((b) => { b.disabled = b === button })
  box.hidden = false
  qr.replaceChildren()
  link.hidden = true
  say('One moment…')
  try {
    const response = await fetch(button.dataset.exchange, { method: 'POST' })
    if (!response.ok) return fail(response.headers.get('x-problem') ?? 'That did not work. Try again.')
    const offered = await response.json()
    if (run !== current) return
    const svg = new DOMParser().parseFromString(offered.qr, 'image/svg+xml').documentElement
    svg.setAttribute('width', '100%')
    svg.removeAttribute('height')
    svg.setAttribute('role', 'img')
    svg.setAttribute('aria-label', 'QR code for your wallet')
    qr.replaceChildren(document.importNode(svg, true))
    link.hidden = false
    link.querySelector('[data-copy]').onclick = async (e) => {
      await navigator.clipboard.writeText(offered.link)
      e.target.textContent = 'Copied'
    }
    say('Scan this with your wallet.')
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    for (let misses = 0; run === current; ) {
      await new Promise((done) => setTimeout(done, 1000))
      let state
      try {
        const answer = await fetch(`/exchanges/${offered.id}`)
        if (answer.status === 404) return fail('This code is no longer valid. Try again.')
        state = await answer.json()
        misses = 0
      } catch {
        if (++misses > 30) return fail('The registry can’t be reached. Try again later.')
        continue
      }
      if (run !== current) return
      if (state.state === 'failed') return fail(`It didn’t work: ${state.text}. You can try again.`)
      if (state.state === 'done') return state.next ? location.assign(state.next) : location.reload()
      if (state.state === 'going') {
        qr.replaceChildren()
        link.hidden = true
        say(state.text)
      }
    }
  } catch {
    fail('The registry can’t be reached. Try again later.')
  }
}

document.addEventListener('click', (e) => {
  const button = e.target.closest?.('[data-exchange]')
  if (button) start(button)
})

// The new request form shows the terms of the chosen contract only
const contracts = document.querySelectorAll('input[name=contract]')
function showTerms() {
  const chosen = document.querySelector('input[name=contract]:checked')?.value
  document.querySelectorAll('[data-terms]').forEach((t) => {
    t.hidden = t.dataset.terms !== chosen
    t.querySelectorAll('input, select').forEach((i) => { i.disabled = t.hidden })
  })
}
contracts.forEach((c) => c.addEventListener('change', showTerms))
if (contracts.length) showTerms()
