// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { DEMO_WORKSPACE_STORAGE_KEY, parseWorkspaceState } from '../../business/workspace-model'
import { BusinessWorkspaceProvider } from '../../business/business-workspace-context'
import { BusinessManagementView } from './business-management-view'

let container: HTMLDivElement
let root: Root

beforeEach(() => {
  window.localStorage.clear()
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  Object.defineProperty(globalThis, 'IS_REACT_ACT_ENVIRONMENT', { configurable: true, value: true })
})

afterEach(async () => {
  await act(async () => root.unmount())
  container.remove()
})

function clickEditButton(branchName: string) {
  const button = container.querySelector<HTMLButtonElement>(`button[aria-label="Edit ${branchName}"]`)
  expect(button, `edit button for ${branchName}`).not.toBeNull()
  act(() => button!.dispatchEvent(new MouseEvent('click', { bubbles: true })))
}

function changeInput(selector: string, value: string) {
  const input = container.querySelector<HTMLInputElement>(selector)
  expect(input, `input ${selector}`).not.toBeNull()
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
  act(() => {
    setter.call(input, value)
    input!.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

describe('BusinessManagementView branch editor', () => {
  it('discards branch A draft when switching to B and submits only B initial data', async () => {
    await act(async () => {
      root.render(<BusinessWorkspaceProvider><BusinessManagementView /></BusinessWorkspaceProvider>)
      await Promise.resolve()
    })

    clickEditButton('Ikeja Demo Hub')
    changeInput('#manage-branch-name', 'Unsaved draft from branch A')
    changeInput('#manage-branch-code', 'A-EDIT')

    clickEditButton('VI Demo Studio')
    expect(container.querySelector<HTMLInputElement>('#manage-branch-name')?.value).toBe('VI Demo Studio')
    expect(container.querySelector<HTMLInputElement>('#manage-branch-code')?.value).toBe('VI-01')

    changeInput('#manage-branch-name', 'Updated branch B')
    const form = container.querySelector<HTMLFormElement>('.branch-editor')
    expect(form).not.toBeNull()
    await act(async () => {
      form!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
      await Promise.resolve()
    })

    const saved = parseWorkspaceState(window.localStorage.getItem(DEMO_WORKSPACE_STORAGE_KEY) ?? '')
    expect(saved?.businesses[0]?.branches.find((branch) => branch.id === 'demo-branch-ikeja'))
      .toMatchObject({ name: 'Ikeja Demo Hub', code: 'IKEJA' })
    expect(saved?.businesses[0]?.branches.find((branch) => branch.id === 'demo-branch-vi'))
      .toMatchObject({ name: 'Updated branch B', code: 'VI-01' })
  })
})
