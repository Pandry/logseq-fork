import '../src/index.css'
import { setupGlobals } from '../src/ui'
import * as React from 'react'
import * as ReactDOM from 'react-dom'

// @ts-ignore
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'

// bootstrap
setupGlobals()

function App() {
  return (
    <main className={'h-screen flex flex-col justify-center items-center gap-4'}>
      <Card className={'sm:w-96'}>
        <CardHeader>
          <CardTitle>Logseq UI</CardTitle>
        </CardHeader>
        <CardContent>
          UI components playground.
        </CardContent>
      </Card>
    </main>
  )
}

// mount app
ReactDOM.render(<App/>, document.querySelector('#app'))
